"""Execute Experiment E1 (behavioral accuracy baseline).

Run from the project root:

    python -m src.run_e1

The pipeline loads and validates the CMU dataset, creates the frozen temporal
split, fits one-class models per user on sessions 1-3, freezes thresholds on
session 4, evaluates once on sessions 5-8, runs the 31-bit quantization
analysis, computes metrics, writes figures/CSV/JSON outputs, and records the
environment and timings.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import logging
import platform
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import numpy as np
import pandas as pd
import psutil
import yaml

from .behavioral_model import DistanceDetector, MahalanobisDetector
from .data_loader import (
    DatasetValidationError,
    feature_matrix,
    file_md5,
    file_sha256,
    load_dataset,
    pseudonymize_subjects,
    resolve_feature_columns,
    validate_dataset,
)
from .metrics import (
    bootstrap_ci,
    compute_auc,
    compute_eer,
    evaluate_threshold,
    roc_points,
    select_threshold_at_eer,
)
from .preprocessing import BitQuantizer
from .quantization import QuantizationResult, fit_quantizer, template_stability
from .split_dataset import (
    attach_split,
    build_split_manifest,
    session_to_split,
    validate_split_manifest,
    write_split_manifest,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODEL_ORDER = ["mahalanobis", "euclidean", "manhattan", "hamming_quantized"]
MODEL_LABELS = {
    "mahalanobis": "Mahalanobis",
    "euclidean": "Euclidean",
    "manhattan": "Manhattan",
    "hamming_quantized": "31-bit Hamming",
}
AGGREGATE_METRICS = ["far", "frr", "eer", "auc", "accuracy", "validation_eer"]

LOGGER = logging.getLogger("qpriv.e1")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _resolve(path: str | Path) -> Path:
    path = Path(path)
    return path if path.is_absolute() else PROJECT_ROOT / path


def load_config(path: str | Path) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        config = yaml.safe_load(handle)
    if not isinstance(config, dict):
        raise ValueError("config.yaml did not produce a mapping")
    return config


def setup_logging(log_dir: Path, run_id: str) -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{run_id}.log"

    LOGGER.setLevel(logging.INFO)
    LOGGER.handlers.clear()
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-7s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    LOGGER.addHandler(file_handler)
    LOGGER.addHandler(stream_handler)
    LOGGER.propagate = False
    return log_path


def package_versions() -> dict[str, str]:
    packages = [
        "numpy",
        "pandas",
        "scipy",
        "scikit-learn",
        "matplotlib",
        "PyYAML",
        "pytest",
        "psutil",
    ]
    versions: dict[str, str] = {}
    for package in packages:
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = "not installed"
    return versions


def environment_report() -> dict[str, Any]:
    memory = psutil.virtual_memory()
    return {
        "timestamp_utc": utc_now().isoformat(),
        "platform": platform.platform(),
        "os": platform.system(),
        "os_version": platform.version(),
        "python_version": sys.version.split()[0],
        "python_executable": sys.executable,
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_physical_cores": psutil.cpu_count(logical=False),
        "cpu_logical_cores": psutil.cpu_count(logical=True),
        "ram_total_gib": round(memory.total / (1024**3), 3),
        "ram_available_gib": round(memory.available / (1024**3), 3),
        "packages": package_versions(),
    }


def _json_default(value: Any) -> Any:
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, (np.bool_,)):
        return bool(value)
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (pd.Timestamp, datetime)):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value)} is not JSON serializable")


def build_detectors(config: Mapping[str, Any]) -> dict[str, Any]:
    models_cfg = config["models"]
    maha_cfg = models_cfg["mahalanobis"]
    preprocessing_cfg = config["preprocessing"]
    detectors: dict[str, Any] = {
        "mahalanobis": MahalanobisDetector(
            ridge_relative=float(maha_cfg["ridge_relative"]),
            ddof=int(maha_cfg["ddof"]),
        )
    }
    if models_cfg.get("euclidean", {}).get("enabled", True):
        detectors["euclidean"] = DistanceDetector(
            metric="euclidean",
            ddof=int(preprocessing_cfg["ddof"]),
            std_floor=float(preprocessing_cfg["std_floor"]),
        )
    if models_cfg.get("manhattan", {}).get("enabled", True):
        detectors["manhattan"] = DistanceDetector(
            metric="manhattan",
            ddof=int(preprocessing_cfg["ddof"]),
            std_floor=float(preprocessing_cfg["std_floor"]),
        )
    return detectors


def _user_split_frames(
    df: pd.DataFrame, user: str
) -> dict[str, pd.DataFrame]:
    """Return the user's own splits and impostor split frames (no test tuning)."""
    own = df["subject_pseudonym"] == user
    return {
        "enrolment": df[own & (df["split"] == "enrolment")],
        "validation_genuine": df[own & (df["split"] == "validation")],
        "validation_impostor": df[(~own) & (df["split"] == "validation")],
        "test_genuine": df[own & (df["split"] == "test")],
        "test_impostor": df[(~own) & (df["split"] == "test")],
    }


def _evaluate_detector_for_user(
    detector: Any,
    frames: Mapping[str, pd.DataFrame],
    features: list[str],
    model_key: str,
    user: str,
    run_id: str,
    timestamp: str,
) -> tuple[dict[str, Any], dict[str, np.ndarray], dict[str, Any]]:
    """Fit on enrolment, freeze on validation, evaluate test once."""
    X_enrol = feature_matrix(frames["enrolment"], features)
    X_val_genuine = feature_matrix(frames["validation_genuine"], features)
    X_val_impostor = feature_matrix(frames["validation_impostor"], features)
    X_test_genuine = feature_matrix(frames["test_genuine"], features)
    X_test_impostor = feature_matrix(frames["test_impostor"], features)

    t0 = time.perf_counter()
    detector.fit(X_enrol)
    train_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    val_genuine_distance = detector.distance(X_val_genuine)
    val_impostor_distance = detector.distance(X_val_impostor)
    validation_ms = (time.perf_counter() - t0) * 1000.0

    val_distance = np.concatenate([val_genuine_distance, val_impostor_distance])
    val_labels = np.concatenate(
        [
            np.ones(val_genuine_distance.size, dtype=int),
            np.zeros(val_impostor_distance.size, dtype=int),
        ]
    )
    selection = select_threshold_at_eer(val_distance, val_labels)
    detector.set_threshold(selection.threshold)

    t0 = time.perf_counter()
    test_genuine_distance = detector.distance(X_test_genuine)
    test_impostor_distance = detector.distance(X_test_impostor)
    test_ms = (time.perf_counter() - t0) * 1000.0

    test_distance = np.concatenate([test_genuine_distance, test_impostor_distance])
    test_labels = np.concatenate(
        [
            np.ones(test_genuine_distance.size, dtype=int),
            np.zeros(test_impostor_distance.size, dtype=int),
        ]
    )
    evaluation = evaluate_threshold(test_distance, test_labels, selection.threshold)
    validation_evaluation = evaluate_threshold(
        val_distance, val_labels, selection.threshold
    )
    auc = compute_auc(test_distance, test_labels)
    test_eer = compute_eer(test_distance, test_labels)

    metric_row = {
        "run_id": run_id,
        "timestamp": timestamp,
        "experiment_id": "E1",
        "model": model_key,
        "user_id_pseudonym": user,
        "threshold": float(selection.threshold),
        "validation_eer": float(selection.eer),
        "validation_far_at_eer": float(selection.far),
        "validation_frr_at_eer": float(selection.frr),
        "validation_far_at_frozen": validation_evaluation.far,
        "validation_frr_at_frozen": validation_evaluation.frr,
        "far": evaluation.far,
        "frr": evaluation.frr,
        "eer": float(test_eer),
        "auc": float(auc),
        "accuracy": evaluation.accuracy,
        "tpr": evaluation.tpr,
        "tnr": evaluation.tnr,
        "tp": evaluation.tp,
        "fp": evaluation.fp,
        "tn": evaluation.tn,
        "fn": evaluation.fn,
        "n_genuine": evaluation.n_genuine,
        "n_impostor": evaluation.n_impostor,
        "n_enrolment": int(X_enrol.shape[0]),
        "n_validation_genuine": int(X_val_genuine.shape[0]),
        "n_validation_impostor": int(X_val_impostor.shape[0]),
        "n_test_genuine": int(X_test_genuine.shape[0]),
        "n_test_impostor": int(X_test_impostor.shape[0]),
        "train_time_ms": float(train_ms),
        "validation_score_time_ms": float(validation_ms),
        "test_score_time_ms": float(test_ms),
        "template_mean_bit_agreement": np.nan,
        "template_unstable_bits": np.nan,
        "template_ones": np.nan,
    }
    score_arrays = {
        "test_distance": test_distance,
        "validation_distance": val_distance,
    }
    return metric_row, score_arrays, {"selection": selection, "test_labels": test_labels}


def _evaluate_quantizer_for_user(
    frames: Mapping[str, pd.DataFrame],
    features: list[str],
    user: str,
    run_id: str,
    timestamp: str,
    config: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, np.ndarray], BitQuantizer, Any]:
    X_enrol = feature_matrix(frames["enrolment"], features)
    X_val_genuine = feature_matrix(frames["validation_genuine"], features)
    X_val_impostor = feature_matrix(frames["validation_impostor"], features)
    X_test_genuine = feature_matrix(frames["test_genuine"], features)
    X_test_impostor = feature_matrix(frames["test_impostor"], features)

    tie_value = 1 if "1" in str(config["quantization"]["majority_tie_break"]) else 0
    t0 = time.perf_counter()
    quantizer = fit_quantizer(X_enrol, tie_value=tie_value)
    train_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    val_genuine_distance = quantizer.hamming(X_val_genuine)
    val_impostor_distance = quantizer.hamming(X_val_impostor)
    validation_ms = (time.perf_counter() - t0) * 1000.0

    val_distance = np.concatenate([val_genuine_distance, val_impostor_distance])
    val_labels = np.concatenate(
        [
            np.ones(val_genuine_distance.size, dtype=int),
            np.zeros(val_impostor_distance.size, dtype=int),
        ]
    )
    selection = select_threshold_at_eer(val_distance, val_labels)

    t0 = time.perf_counter()
    test_genuine_distance = quantizer.hamming(X_test_genuine)
    test_impostor_distance = quantizer.hamming(X_test_impostor)
    test_ms = (time.perf_counter() - t0) * 1000.0

    test_distance = np.concatenate([test_genuine_distance, test_impostor_distance])
    test_labels = np.concatenate(
        [
            np.ones(test_genuine_distance.size, dtype=int),
            np.zeros(test_impostor_distance.size, dtype=int),
        ]
    )
    evaluation = evaluate_threshold(test_distance, test_labels, selection.threshold)
    validation_evaluation = evaluate_threshold(
        val_distance, val_labels, selection.threshold
    )
    auc = compute_auc(test_distance, test_labels)
    test_eer = compute_eer(test_distance, test_labels)

    template = quantizer.transform_template()
    stability = template_stability(quantizer.transform_bits(X_enrol), template)
    metric_row = {
        "run_id": run_id,
        "timestamp": timestamp,
        "experiment_id": "E1",
        "model": "hamming_quantized",
        "user_id_pseudonym": user,
        "threshold": float(selection.threshold),
        "validation_eer": float(selection.eer),
        "validation_far_at_eer": float(selection.far),
        "validation_frr_at_eer": float(selection.frr),
        "validation_far_at_frozen": validation_evaluation.far,
        "validation_frr_at_frozen": validation_evaluation.frr,
        "far": evaluation.far,
        "frr": evaluation.frr,
        "eer": float(test_eer),
        "auc": float(auc),
        "accuracy": evaluation.accuracy,
        "tpr": evaluation.tpr,
        "tnr": evaluation.tnr,
        "tp": evaluation.tp,
        "fp": evaluation.fp,
        "tn": evaluation.tn,
        "fn": evaluation.fn,
        "n_genuine": evaluation.n_genuine,
        "n_impostor": evaluation.n_impostor,
        "n_enrolment": int(X_enrol.shape[0]),
        "n_validation_genuine": int(X_val_genuine.shape[0]),
        "n_validation_impostor": int(X_val_impostor.shape[0]),
        "n_test_genuine": int(X_test_genuine.shape[0]),
        "n_test_impostor": int(X_test_impostor.shape[0]),
        "train_time_ms": float(train_ms),
        "validation_score_time_ms": float(validation_ms),
        "test_score_time_ms": float(test_ms),
        "template_mean_bit_agreement": stability["mean_bit_agreement"],
        "template_unstable_bits": stability["unstable_bits_agreement_lt_0_8"],
        "template_ones": int(template.sum()),
    }
    score_arrays = {
        "test_distance": test_distance,
        "validation_distance": val_distance,
    }
    return metric_row, score_arrays, quantizer, selection


def run_experiment(config_path: str | Path) -> dict[str, Any]:
    config = load_config(config_path)
    project_cfg = config["project"]
    seed = int(project_cfg["seed"])
    run_start = utc_now()
    run_id = f"E1_{run_start.strftime('%Y%m%dT%H%M%SZ')}_{secrets.token_hex(3)}"
    timestamp = run_start.isoformat()

    logs_dir = _resolve(config["output"]["logs_dir"])
    log_path = setup_logging(logs_dir, run_id)
    LOGGER.info("Starting %s (run_id=%s)", project_cfg["experiment_id"], run_id)
    LOGGER.info("Project root: %s", PROJECT_ROOT)
    LOGGER.info("Config: %s", Path(config_path).resolve())

    timings: dict[str, float] = {}
    stage_start = time.perf_counter()

    # ------------------------------------------------------------------ data
    t0 = time.perf_counter()
    dataset_path = _resolve(config["dataset"]["path"])
    df_raw = load_dataset(dataset_path)
    timings["load_dataset_s"] = time.perf_counter() - t0

    md5 = file_md5(dataset_path)
    sha256 = file_sha256(dataset_path)
    expected_md5 = str(config["dataset"]["expected_md5"]).lower()
    expected_sha256 = str(config["dataset"]["expected_sha256"]).lower()
    if md5 != expected_md5:
        raise RuntimeError(
            f"Dataset MD5 mismatch: expected {expected_md5}, found {md5}"
        )
    if sha256 != expected_sha256:
        raise RuntimeError(
            f"Dataset SHA-256 mismatch: expected {expected_sha256}, found {sha256}"
        )
    LOGGER.info("Dataset hashes verified (MD5=%s, SHA-256=%s)", md5, sha256)

    t0 = time.perf_counter()
    try:
        dataset_report = validate_dataset(df_raw, config, path=dataset_path)
    except DatasetValidationError as exc:
        LOGGER.error("Dataset validation failed: %s", exc)
        raise
    timings["validate_dataset_s"] = time.perf_counter() - t0
    LOGGER.info(
        "Dataset validated: %d rows, %d subjects, %d sessions, %d features, "
        "missing=%d, duplicate_keys=%d",
        dataset_report.n_rows,
        dataset_report.n_subjects,
        dataset_report.n_sessions,
        dataset_report.n_features,
        dataset_report.missing_values,
        dataset_report.duplicate_keys,
    )
    if dataset_report.warnings:
        for warning in dataset_report.warnings:
            LOGGER.warning(warning)

    features = resolve_feature_columns(df_raw, config)
    df, subject_map = pseudonymize_subjects(df_raw)
    subject_map_path = _resolve(config["output"]["subject_map"])
    subject_map_path.parent.mkdir(parents=True, exist_ok=True)
    subject_map.to_csv(subject_map_path, index=False)
    LOGGER.info("Subject pseudonym map written to %s", subject_map_path)

    # ----------------------------------------------------------------- split
    t0 = time.perf_counter()
    manifest = build_split_manifest(df, config)
    split_summary = validate_split_manifest(manifest, config)
    manifest_path = _resolve(config["output"]["split_manifest"])
    write_split_manifest(manifest, manifest_path)
    df = attach_split(df, manifest)
    timings["build_split_s"] = time.perf_counter() - t0
    LOGGER.info(
        "Split manifest written to %s | rows per split: %s",
        manifest_path,
        split_summary["rows_per_split"],
    )
    LOGGER.info("Frozen session mapping: %s", session_to_split(config))

    users = sorted(df["subject_pseudonym"].unique())
    if len(users) != int(config["dataset"]["n_subjects"]):
        raise RuntimeError("Pseudonymized user count does not match the dataset")
    LOGGER.info("Users to evaluate: %d", len(users))

    detector_factories = build_detectors(config)
    user_metric_rows: list[dict[str, Any]] = []
    raw_frames: list[pd.DataFrame] = []

    # ------------------------------------------------------- per-user models
    loop_start = time.perf_counter()
    for user_index, user in enumerate(users, start=1):
        frames = _user_split_frames(df, user)
        expected_counts = (
            len(frames["enrolment"]) == 150
            and len(frames["validation_genuine"]) == 50
            and len(frames["validation_impostor"]) == 2500
            and len(frames["test_genuine"]) == 200
            and len(frames["test_impostor"]) == 10000
        )
        if not expected_counts:
            raise RuntimeError(
                f"Unexpected split counts for {user}: "
                f"{ {name: len(frame) for name, frame in frames.items()} }"
            )

        model_outputs: dict[str, dict[str, Any]] = {}
        for model_key, detector in detector_factories.items():
            metric_row, arrays, extra = _evaluate_detector_for_user(
                detector,
                frames,
                features,
                model_key,
                user,
                run_id,
                timestamp,
            )
            user_metric_rows.append(metric_row)
            model_outputs[model_key] = {
                "row": metric_row,
                "test_distance": arrays["test_distance"],
                "selection": extra["selection"],
                "test_labels": extra["test_labels"],
            }

        quant_row, quant_arrays, _quantizer, quant_selection = (
            _evaluate_quantizer_for_user(
                frames, features, user, run_id, timestamp, config
            )
        )
        user_metric_rows.append(quant_row)
        model_outputs["hamming_quantized"] = {
            "row": quant_row,
            "test_distance": quant_arrays["test_distance"],
            "selection": quant_selection,
            "test_labels": np.concatenate(
                [
                    np.ones(len(frames["test_genuine"]), dtype=int),
                    np.zeros(len(frames["test_impostor"]), dtype=int),
                ]
            ),
        }

        # One raw row per test attempt, with all four model scores.  No raw
        # timing features or direct subject identifiers are exported.
        test_meta = pd.concat(
            [frames["test_genuine"], frames["test_impostor"]], ignore_index=True
        )
        raw = pd.DataFrame(
            {
                "run_id": run_id,
                "timestamp": timestamp,
                "experiment_id": "E1",
                "user_id_pseudonym": user,
                "source_subject_pseudonym": test_meta["subject_pseudonym"].to_numpy(),
                "session_id": test_meta["sessionIndex"].astype(int).to_numpy(),
                "trial_id": test_meta["rep"].astype(int).to_numpy(),
                "split": "test",
                "label": np.where(
                    model_outputs["mahalanobis"]["test_labels"] == 1,
                    "genuine",
                    "impostor",
                ),
                "label_binary": model_outputs["mahalanobis"]["test_labels"],
                "parameter_set": (
                    "maha_ridge_rel="
                    f"{config['models']['mahalanobis']['ridge_relative']};"
                    "euclid_z;manh_z;ham31_median_majority"
                ),
                "seed": seed,
            }
        )
        for model_key in ("mahalanobis", "euclidean", "manhattan", "hamming_quantized"):
            output = model_outputs[model_key]
            distance = output["test_distance"]
            threshold = float(output["selection"].threshold)
            raw[f"{model_key}_distance"] = distance
            raw[f"{model_key}_threshold"] = threshold
            raw[f"{model_key}_accept"] = distance <= threshold
        # Primary-model outcome is included for the guide's minimum schema.
        raw["outcome"] = np.where(
            model_outputs["mahalanobis"]["test_distance"]
            <= float(model_outputs["mahalanobis"]["selection"].threshold),
            "accepted",
            "rejected",
        )
        raw_frames.append(raw)

        if user_index == 1 or user_index % 10 == 0 or user_index == len(users):
            LOGGER.info(
                "Scored user %3d/%d (%s): primary EER=%.4f, AUC=%.4f, "
                "threshold=%.4f",
                user_index,
                len(users),
                user,
                model_outputs["mahalanobis"]["row"]["eer"],
                model_outputs["mahalanobis"]["row"]["auc"],
                model_outputs["mahalanobis"]["row"]["threshold"],
            )
    timings["per_user_models_s"] = time.perf_counter() - loop_start

    # ---------------------------------------------------------------- export
    t0 = time.perf_counter()
    user_metrics = pd.DataFrame(user_metric_rows)
    user_metrics["model"] = pd.Categorical(
        user_metrics["model"], categories=MODEL_ORDER, ordered=True
    )
    user_metrics = user_metrics.sort_values(
        ["model", "user_id_pseudonym"], kind="mergesort"
    ).reset_index(drop=True)

    quantized_rows = user_metrics[
        user_metrics["model"] == "hamming_quantized"
    ]
    quantization_summary = {
        "n_bits": int(config["quantization"]["n_bits"]),
        "n_users": int(len(quantized_rows)),
        "template_ones_mean": float(quantized_rows["template_ones"].mean()),
        "template_ones_min": int(quantized_rows["template_ones"].min()),
        "template_ones_max": int(quantized_rows["template_ones"].max()),
        "mean_bit_agreement_mean": float(
            quantized_rows["template_mean_bit_agreement"].mean()
        ),
        "unstable_bits_mean": float(
            quantized_rows["template_unstable_bits"].mean()
        ),
        "frozen_rule": (
            "per-feature enrolment median; bit=1 if value >= threshold; "
            "template=bitwise majority; exact majority tie -> 1"
        ),
        "measured_template_finding": (
            "With a median threshold and '>=' rule, at least half of the "
            "enrolment bits are 1 for every feature. Exact ties are broken to "
            "1, so the frozen majority template is all ones for every user. "
            "This is reported as an E1 negative finding for the first-pass "
            "31-bit representation; it is not silently repaired."
        ),
    }

    raw_scores = pd.concat(raw_frames, ignore_index=True)
    raw_path = _resolve(config["output"]["raw_scores"])
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    raw_scores.to_csv(raw_path, index=False, float_format="%.6g")
    LOGGER.info("Raw test scores written to %s (%d rows)", raw_path, len(raw_scores))

    user_path = _resolve(config["output"]["user_metrics"])
    user_path.parent.mkdir(parents=True, exist_ok=True)
    user_metrics.to_csv(user_path, index=False, float_format="%.10g")
    LOGGER.info("Per-user metrics written to %s (%d rows)", user_path, len(user_metrics))

    # ---------------------------------------------------------- aggregation
    n_resamples = int(config["evaluation"]["bootstrap_resamples"])
    confidence = float(config["evaluation"]["confidence_level"])
    aggregate_rows: list[dict[str, Any]] = []
    aggregate_lookup: dict[str, dict[str, dict[str, float]]] = {}
    for model_key in MODEL_ORDER:
        subset = user_metrics[user_metrics["model"] == model_key]
        aggregate_lookup[model_key] = {}
        for metric in AGGREGATE_METRICS:
            values = subset[metric].to_numpy(dtype=float)
            ci = bootstrap_ci(
                values,
                n_resamples=n_resamples,
                confidence=confidence,
                seed=seed + MODEL_ORDER.index(model_key) + 1,
            )
            row = {
                "run_id": run_id,
                "experiment_id": "E1",
                "model": model_key,
                "metric": metric,
                "mean": float(np.mean(values)),
                "median": float(np.median(values)),
                "std": float(np.std(values, ddof=1)),
                "min": float(np.min(values)),
                "max": float(np.max(values)),
                "ci_low": ci["ci_low"],
                "ci_high": ci["ci_high"],
                "n_users": int(values.size),
                "bootstrap_resamples": n_resamples,
                "confidence": confidence,
            }
            aggregate_rows.append(row)
            aggregate_lookup[model_key][metric] = {
                key: row[key]
                for key in ("mean", "median", "std", "min", "max", "ci_low", "ci_high")
            }
    aggregate = pd.DataFrame(aggregate_rows)
    agg_path = _resolve(config["output"]["aggregate_metrics"])
    agg_path.parent.mkdir(parents=True, exist_ok=True)
    aggregate.to_csv(agg_path, index=False, float_format="%.10g")
    LOGGER.info("Aggregate metrics written to %s", agg_path)
    timings["metrics_export_s"] = time.perf_counter() - t0

    # ------------------------------------------------------------- figures
    t0 = time.perf_counter()
    roc_data = _build_roc_data(raw_scores, user_metrics, config)
    det_data = _build_det_data(raw_scores, user_metrics, config)
    figures_dir = _resolve(config["output"]["figures_dir"])
    figures_dir.mkdir(parents=True, exist_ok=True)

    from . import visualization

    figure_paths = {
        "roc": visualization.plot_roc_curves(
            roc_data, figures_dir / "E1_roc_curve.png"
        ),
        "det": visualization.plot_det_curves(
            det_data, figures_dir / "E1_det_curve.png"
        ),
        "score_distribution": visualization.plot_score_distribution(
            raw_scores, figures_dir / "E1_score_distribution.png"
        ),
        "far_frr": visualization.plot_far_frr_comparison(
            aggregate, figures_dir / "E1_far_frr_comparison.png"
        ),
        "per_user_eer": visualization.plot_per_user_eer(
            user_metrics, figures_dir / "E1_per_user_eer.png"
        ),
        "hamming": visualization.plot_hamming_distribution(
            raw_scores, figures_dir / "E1_hamming_distribution.png"
        ),
    }
    timings["figures_s"] = time.perf_counter() - t0
    for name, path in figure_paths.items():
        LOGGER.info("Figure %-18s -> %s", name, path)

    # --------------------------------------------------------- summary/export
    t0 = time.perf_counter()
    primary = user_metrics[user_metrics["model"] == "mahalanobis"].sort_values(
        "eer", kind="mergesort"
    )
    top_and_bottom = {
        "best_5": primary.head(5)[
            ["user_id_pseudonym", "eer", "far", "frr", "auc", "threshold"]
        ].to_dict("records"),
        "worst_5": primary.tail(5)[
            ["user_id_pseudonym", "eer", "far", "frr", "auc", "threshold"]
        ].to_dict("records"),
    }

    timings["total_s"] = time.perf_counter() - stage_start
    summary = {
        "run": {
            "run_id": run_id,
            "experiment_id": "E1",
            "started_utc": run_start.isoformat(),
            "finished_utc": utc_now().isoformat(),
            "seed": seed,
            "config_path": str(Path(config_path).resolve()),
            "log_path": str(log_path),
            "git_commit": _git_commit(),
        },
        "dataset": dataset_report.to_dict(),
        "split": split_summary,
        "config": config,
        "environment": environment_report(),
        "model_summary": {
            "primary": "Mahalanobis-distance one-class detector",
            "primary_parameters": config["models"]["mahalanobis"],
            "secondary": ["euclidean", "manhattan"],
            "quantized": "31-bit median quantizer with majority template",
            "score_direction": (
                "distance: larger = more dissimilar; similarity = -distance; "
                "accept when distance <= frozen threshold"
            ),
        },
        "threshold_protocol": {
            "fit_split": "validation (session 4)",
            "method": config["threshold"]["method"],
            "test_used_for_threshold_selection": False,
            "test_split": "sessions 5-8, scored once after threshold freeze",
        },
        "aggregate": aggregate_lookup,
        "quantization_summary": quantization_summary,
        "primary_user_extremes": top_and_bottom,
        "timings": timings,
        "outputs": {
            "split_manifest": str(manifest_path),
            "subject_map": str(subject_map_path),
            "raw_scores": str(raw_path),
            "user_metrics": str(user_path),
            "aggregate_metrics": str(agg_path),
            "figures": {name: str(path) for name, path in figure_paths.items()},
        },
        "interpretation_guardrails": [
            "Classifier/matcher-only results are a baseline, not full QPriv-ZTA accuracy.",
            "The CMU benchmark is fixed-password typing, not continuous free-text typing.",
            "No false-accepts-per-hour or real-time detection claim is supported.",
            "EER is computed from the test ROC as a descriptive summary; the deployed "
            "acceptance threshold was selected on validation only.",
            "Impostor trials reuse each other subject's attempts across target users "
            "(balanced CMU-style design); per-user and macro summaries are reported.",
            "Subject identifiers in result files are pseudonymous U-labels.",
        ],
    }
    summary_path = _resolve(config["output"]["summary_json"])
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with open(summary_path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, default=_json_default)

    env_path = logs_dir / "E1_environment.json"
    with open(env_path, "w", encoding="utf-8") as handle:
        json.dump(summary["environment"], handle, indent=2, default=_json_default)

    timings["summary_export_s"] = time.perf_counter() - t0
    timings_df = pd.DataFrame(
        [{"run_id": run_id, "stage": stage, "seconds": value} for stage, value in timings.items()]
    )
    timings_df.to_csv(logs_dir / "E1_timings.csv", index=False, float_format="%.6f")

    LOGGER.info("Summary written to %s", summary_path)
    LOGGER.info("Environment report written to %s", env_path)
    LOGGER.info("Total wall time: %.2f s", timings["total_s"])
    _log_headline(aggregate_lookup)
    return summary


def _git_commit() -> str:
    """Return the current git commit, or a clear unavailable marker."""
    import subprocess

    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:
        pass
    return "unavailable (not a git repository at run time)"


def _interpolate_curve(
    x: np.ndarray, y: np.ndarray, grid: np.ndarray
) -> np.ndarray:
    """Interpolate a monotone ROC curve onto a common grid."""
    x = np.asarray(x, dtype=float)
    y = np.asarray(y, dtype=float)
    if x.size == 0:
        return np.full_like(grid, np.nan, dtype=float)
    # Collapse duplicate FPR values, keeping the highest TPR (right-continuous
    # empirical ROC).
    order = np.argsort(x, kind="mergesort")
    x_sorted = x[order]
    y_sorted = y[order]
    unique_x, inverse = np.unique(x_sorted, return_inverse=True)
    max_y = np.zeros_like(unique_x, dtype=float)
    np.maximum.at(max_y, inverse, y_sorted)
    return np.interp(grid, unique_x, max_y)


def _build_roc_data(
    raw_scores: pd.DataFrame,
    user_metrics: pd.DataFrame,
    config: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    grid = np.linspace(0.0, 1.0, int(config["evaluation"]["roc_grid_points"]))
    output: dict[str, dict[str, Any]] = {}
    for model_key in MODEL_ORDER:
        tprs = []
        per_user = []
        for _user, group in raw_scores.groupby("user_id_pseudonym", observed=True):
            fpr, tpr, _ = roc_points(
                group[f"{model_key}_distance"].to_numpy(dtype=float),
                group["label_binary"].to_numpy(dtype=int),
            )
            tpr_grid = _interpolate_curve(fpr, tpr, grid)
            tprs.append(tpr_grid)
            step = max(1, len(fpr) // 80)
            per_user.append((fpr[::step], tpr[::step]))
        matrix = np.vstack(tprs)
        auc_mean = float(
            user_metrics.loc[user_metrics["model"] == model_key, "auc"].mean()
        )
        output[model_key] = {
            "fpr": grid,
            "tpr_mean": matrix.mean(axis=0),
            "tpr_q25": np.percentile(matrix, 25, axis=0),
            "tpr_q75": np.percentile(matrix, 75, axis=0),
            "auc_mean": auc_mean,
            "per_user": per_user,
        }
    return output


def _build_det_data(
    raw_scores: pd.DataFrame,
    user_metrics: pd.DataFrame,
    config: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    lo = float(config["evaluation"]["det_min_rate"])
    hi = float(config["evaluation"]["det_max_rate"])
    grid = np.linspace(lo, hi, int(config["evaluation"]["roc_grid_points"]))
    output: dict[str, dict[str, Any]] = {}
    for model_key in MODEL_ORDER:
        curves = []
        for _user, group in raw_scores.groupby("user_id_pseudonym", observed=True):
            fpr, tpr, _ = roc_points(
                group[f"{model_key}_distance"].to_numpy(dtype=float),
                group["label_binary"].to_numpy(dtype=int),
            )
            fnr = 1.0 - tpr
            curves.append(_interpolate_curve(fpr, fnr, grid))
        matrix = np.vstack(curves)
        output[model_key] = {
            "far": grid,
            "fnr_mean": matrix.mean(axis=0),
            "eer_mean": float(
                user_metrics.loc[user_metrics["model"] == model_key, "eer"].mean()
            ),
        }
    return output


def _log_headline(aggregate: Mapping[str, Mapping[str, Mapping[str, float]]]) -> None:
    LOGGER.info("-" * 78)
    LOGGER.info(
        "%-22s %8s %8s %8s %8s %8s",
        "model",
        "FAR",
        "FRR",
        "EER",
        "AUC",
        "acc",
    )
    for model_key in MODEL_ORDER:
        values = aggregate[model_key]
        LOGGER.info(
            "%-22s %8.4f %8.4f %8.4f %8.4f %8.4f",
            MODEL_LABELS[model_key],
            values["far"]["mean"],
            values["frr"]["mean"],
            values["eer"]["mean"],
            values["auc"]["mean"],
            values["accuracy"]["mean"],
        )
    LOGGER.info("-" * 78)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run QPriv-ZTA Experiment E1")
    parser.add_argument(
        "--config",
        default=str(PROJECT_ROOT / "configs" / "config.yaml"),
        help="Path to the frozen YAML configuration",
    )
    args = parser.parse_args()
    run_experiment(args.config)


if __name__ == "__main__":
    main()
