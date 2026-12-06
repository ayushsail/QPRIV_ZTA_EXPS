"""Execute Experiment E2 (fuzzy reconstruction).

Run from the project root:

    python -m src.experiments.run_e2

Pipeline:

1. Load the frozen E1 dataset/split and verify hashes and attempt counts.
2. Fit the frozen E1 31-bit median quantizer on enrolment only.
3. Build the supported BCH(31, k) codes from ``galois``.
4. Generate a random codeword and helper data ``P = w XOR c`` per user/code.
5. Sweep all codes on the validation split using validation-only selection.
6. Freeze one configuration, write the selection record, then evaluate test once.
7. Write per-attempt results, per-user metrics, aggregates, figures and report.
8. Check that E1 outputs and the dataset are unchanged and that no secret
   material appears in exported files.

The formal test evaluation uses the frozen E1 quantizer only.  The strict
``>`` diagnostic is evaluated on validation only and is clearly labelled.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import logging
import platform
import secrets
import sys
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

import numpy as np
import pandas as pd
import yaml

from ..data_loader import (
    DatasetValidationError,
    feature_matrix,
    file_md5,
    file_sha256,
    load_dataset,
    pseudonymize_subjects,
    resolve_feature_columns,
    validate_dataset,
)
from ..fuzzy.bch_encoder import BCHCode, BCHConfig, build_codes
from ..fuzzy.helper_data import HelperRecord, make_helper_record
from ..fuzzy.quantizer import EnrolmentQuantizer, QuantizerSpec, fit_quantizer
from ..fuzzy.reconstruction import ReconstructionBatch, reconstruct_batch
from ..metrics import bootstrap_ci
from ..preprocessing import BitQuantizer
from ..run_e1 import _git_commit, _json_default, environment_report
from ..split_dataset import (
    attach_split,
    build_split_manifest,
    session_to_split,
    validate_split_manifest,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
LOGGER = logging.getLogger("qpriv.e2")

SPLIT_ORDER = ("validation", "test")
QUANTIZER_METRICS = (
    "genuine_success_rate",
    "impostor_rate",
    "youden_j",
    "hamming_genuine_mean",
    "hamming_impostor_mean",
    "decoder_failure_rate_genuine",
    "decoder_failure_rate_impostor",
    "miscorrection_rate_genuine",
    "miscorrection_rate_impostor",
)

E1_OUTPUT_GLOBS = (
    "results/E1_summary.json",
    "results/E1_report.md",
    "results/processed/E1_*.csv",
    "results/raw/E1_scores.csv",
    "figures/E1_*.png",
)


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
def _resolve(path: str | Path) -> Path:
    path = Path(path)
    return path if path.is_absolute() else PROJECT_ROOT / path


def deep_merge(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, Mapping) and isinstance(merged.get(key), Mapping):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_e2_config(path: str | Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load the E2 overrides and merge them over the frozen E1 config."""
    config_path = Path(path)
    with open(config_path, "r", encoding="utf-8") as handle:
        e2_config = yaml.safe_load(handle)
    if not isinstance(e2_config, dict):
        raise ValueError("config_e2.yaml did not produce a mapping")

    base_rel = e2_config.get("project", {}).get("base_config")
    if not base_rel:
        raise ValueError("config_e2.yaml must set project.base_config")
    base_path = _resolve(base_rel)
    with open(base_path, "r", encoding="utf-8") as handle:
        base_config = yaml.safe_load(handle)
    if not isinstance(base_config, dict):
        raise ValueError("base config did not produce a mapping")

    config = deep_merge(base_config, e2_config)
    # E2 has its own output tree; do not inherit E1 output paths.
    config["output"] = dict(e2_config["output"])
    config["project"]["experiment_id"] = "E2"
    config["project"]["base_config"] = str(base_path.relative_to(PROJECT_ROOT))
    validate_e2_config(config)
    return config, base_config


def validate_e2_config(config: Mapping[str, Any]) -> None:
    dataset = config["dataset"]
    split = config["split"]
    quantization = config["quantization"]
    bch = config["bch"]
    quantizer = config["quantizer"]
    evaluation = config["evaluation"]

    if int(dataset["n_features"]) != 31:
        raise ValueError("E2 is fixed to the 31 CMU timing features")
    if int(quantization["n_bits"]) != 31:
        raise ValueError("E2 is fixed to the 31-bit E1 representation")
    if ">=" not in str(quantization["bit_rule"]):
        raise ValueError("The frozen E1 bit rule must use '>='")
    if list(split["enrolment_sessions"]) != [1, 2, 3]:
        raise ValueError("Frozen enrolment sessions must be 1-3")
    if list(split["validation_sessions"]) != [4]:
        raise ValueError("Frozen validation session must be 4")
    if list(split["test_sessions"]) != [5, 6, 7, 8]:
        raise ValueError("Frozen test sessions must be 5-8")
    if int(bch["n"]) != 31:
        raise ValueError("E2 requires BCH n = 31")

    names = [spec["name"] for spec in bch["configs"]]
    if len(names) != len(set(names)):
        raise ValueError("Duplicate BCH configuration names")
    for item in bch["configs"]:
        if int(item["k"]) < 1 or int(item["k"]) >= 31:
            raise ValueError(f"Unsupported BCH k={item['k']}")

    specs = {spec["name"]: spec for spec in quantizer["specs"]}
    if quantizer["primary"] not in specs:
        raise ValueError("quantizer.primary is not defined in quantizer.specs")
    if quantizer["diagnostic"] not in specs:
        raise ValueError("quantizer.diagnostic is not defined in quantizer.specs")
    if specs[quantizer["primary"]]["bit_rule"] != "ge":
        raise ValueError("The primary quantizer must reuse the E1 '>=' rule")
    if specs[quantizer["primary"]]["majority_tie"] != 1:
        raise ValueError("The primary quantizer must reuse E1's tie->1 rule")

    for key in ("min_genuine_success", "max_impostor_rate"):
        value = float(bch["selection"][key])
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"bch.selection.{key} must be in [0, 1]")

    if int(evaluation["bootstrap_resamples"]) <= 0:
        raise ValueError("evaluation.bootstrap_resamples must be positive")
    if not 0.5 < float(evaluation["confidence_level"]) < 1.0:
        raise ValueError("evaluation.confidence_level must be in (0.5, 1)")
    if int(evaluation["latency_samples_per_user_class"]) <= 0:
        raise ValueError("latency_samples_per_user_class must be positive")

    for key, value in config["output"].items():
        path = str(value).replace("\\", "/")
        if key == "figures_dir":
            # E1 writes figures/E1_*.png directly under figures/.  E2 follows
            # the same convention with E2_*.png file names.
            if path.rstrip("/") != "figures":
                raise ValueError("E2 figures_dir must be 'figures'")
        elif key == "logs_dir":
            if path.rstrip("/") != "logs":
                raise ValueError("E2 logs_dir must be 'logs'")
        elif not (
            path.startswith("results/raw/E2")
            or path.startswith("results/processed/E2")
            or path.startswith("results/E2")
            or path.startswith("logs/E2")
        ):
            raise ValueError(f"Unexpected E2 output path for {key}: {value}")


# --------------------------------------------------------------------------- #
# Logging and environment
# --------------------------------------------------------------------------- #
def setup_logging(log_path: str | Path) -> Path:
    log_path = _resolve(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    LOGGER.setLevel(logging.INFO)
    LOGGER.handlers.clear()
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-7s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler = logging.FileHandler(log_path, mode="w", encoding="utf-8")
    file_handler.setFormatter(formatter)
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    LOGGER.addHandler(file_handler)
    LOGGER.addHandler(stream_handler)
    LOGGER.propagate = False
    return log_path


def _environment_with_e2_packages() -> dict[str, Any]:
    env = environment_report()
    packages = dict(env.get("packages", {}))
    for name in ("galois", "bchlib"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = "not installed"
    env["packages"] = packages
    return env


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_e1_outputs() -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for pattern in E1_OUTPUT_GLOBS:
        for path in sorted(PROJECT_ROOT.glob(pattern)):
            if path.is_file():
                snapshot[str(path.relative_to(PROJECT_ROOT))] = _hash_file(path)
    return snapshot


def verify_e1_outputs(before: Mapping[str, str]) -> dict[str, Any]:
    after = snapshot_e1_outputs()
    changed = sorted(
        key for key in set(before) | set(after) if before.get(key) != after.get(key)
    )
    return {
        "checked_files": len(before),
        "unchanged": len(changed) == 0,
        "changed_files": changed,
    }


# --------------------------------------------------------------------------- #
# Data preparation
# --------------------------------------------------------------------------- #
def prepare_dataset(config: Mapping[str, Any]) -> tuple[pd.DataFrame, list[str], list[str], dict, dict]:
    dataset_path = _resolve(config["dataset"]["path"])
    df_raw = load_dataset(dataset_path)
    md5 = file_md5(dataset_path)
    sha256 = file_sha256(dataset_path)
    expected_md5 = str(config["dataset"]["expected_md5"]).lower()
    expected_sha256 = str(config["dataset"]["expected_sha256"]).lower()
    if md5 != expected_md5:
        raise RuntimeError(f"Dataset MD5 mismatch: expected {expected_md5}, found {md5}")
    if sha256 != expected_sha256:
        raise RuntimeError(
            f"Dataset SHA-256 mismatch: expected {expected_sha256}, found {sha256}"
        )
    LOGGER.info("Dataset hashes verified (MD5=%s, SHA-256=%s)", md5, sha256)

    try:
        dataset_report = validate_dataset(df_raw, config, path=dataset_path)
    except DatasetValidationError as exc:
        LOGGER.error("Dataset validation failed: %s", exc)
        raise

    features = resolve_feature_columns(df_raw, config)
    df, subject_map = pseudonymize_subjects(df_raw)

    # E1's local pseudonym map is not rewritten by E2.  If it exists, verify
    # that the deterministic mapping is identical; never export raw subjects.
    map_path = PROJECT_ROOT / "configs" / "subject_pseudonym_map.csv"
    if map_path.exists():
        existing = pd.read_csv(map_path)
        expected = subject_map.sort_values("subject").reset_index(drop=True)
        if not existing.sort_values("subject").reset_index(drop=True).equals(expected):
            raise RuntimeError(
                "Existing subject pseudonym map does not match the deterministic "
                "E1 mapping; refusing to continue."
            )
        LOGGER.info("Verified existing subject pseudonym map (%d users)", len(existing))
    else:
        LOGGER.warning(
            "E1 subject pseudonym map not found; E2 uses the deterministic "
            "mapping in memory only (no map file is written)."
        )

    manifest = build_split_manifest(df, config)
    split_summary = validate_split_manifest(manifest, config)
    df = attach_split(df, manifest)
    users = sorted(df["subject_pseudonym"].unique())
    if len(users) != int(config["dataset"]["n_subjects"]):
        raise RuntimeError("Pseudonymized user count does not match the dataset")

    expected = {
        "enrolment": 150,
        "validation_genuine": 50,
        "test_genuine": 200,
    }
    for user in users:
        own = df["subject_pseudonym"] == user
        counts = {
            "enrolment": int((own & (df["split"] == "enrolment")).sum()),
            "validation_genuine": int((own & (df["split"] == "validation")).sum()),
            "test_genuine": int((own & (df["split"] == "test")).sum()),
        }
        if counts != expected:
            raise RuntimeError(f"Unexpected split counts for {user}: {counts}")
    LOGGER.info(
        "Split verified: %s | users=%d | sessions=%s",
        split_summary["rows_per_split"],
        len(users),
        session_to_split(config),
    )
    return df, features, users, dataset_report.to_dict(), split_summary


def parse_bch_configs(config: Mapping[str, Any]) -> list[BCHConfig]:
    return [
        BCHConfig(name=str(item["name"]), k=int(item["k"]), n=int(config["bch"]["n"]))
        for item in config["bch"]["configs"]
    ]


def fit_quantizers(
    df: pd.DataFrame,
    features: list[str],
    users: Iterable[str],
    config: Mapping[str, Any],
) -> tuple[dict[tuple[str, str], EnrolmentQuantizer], list[dict[str, Any]]]:
    specs = {
        str(spec["name"]): QuantizerSpec(
            name=str(spec["name"]),
            bit_rule=str(spec["bit_rule"]),
            majority_tie=int(spec["majority_tie"]),
        )
        for spec in config["quantizer"]["specs"]
    }
    order = [str(config["quantizer"]["primary"]), str(config["quantizer"]["diagnostic"])]
    fitted: dict[tuple[str, str], EnrolmentQuantizer] = {}
    metadata: list[dict[str, Any]] = []
    for user in users:
        X_enrol = feature_matrix(
            df.loc[
                (df["subject_pseudonym"] == user) & (df["split"] == "enrolment")
            ],
            features,
        )
        for name in order:
            quantizer = fit_quantizer(X_enrol, specs[name])
            fitted[(user, name)] = quantizer
            stats = quantizer.stability(X_enrol)
            metadata.append(
                {
                    "user_id_pseudonym": user,
                    "quantizer": name,
                    **stats,
                    **quantizer.to_metadata(),
                }
            )
    return fitted, metadata


def prepare_enrolment(
    df: pd.DataFrame,
    features: list[str],
    users: list[str],
    codes: Mapping[str, BCHCode],
    quantizers: Mapping[tuple[str, str], EnrolmentQuantizer],
    config: Mapping[str, Any],
) -> tuple[
    dict[tuple[str, str, str], HelperRecord],
    dict[tuple[str, str], np.ndarray],
    list[dict[str, Any]],
]:
    """Generate codewords and helper data; keep codewords in volatile memory."""
    seed = int(config["project"]["seed"])
    quantizer_names = [
        str(config["quantizer"]["primary"]),
        str(config["quantizer"]["diagnostic"]),
    ]
    helpers: dict[tuple[str, str, str], HelperRecord] = {}
    secrets_in_memory: dict[tuple[str, str], np.ndarray] = {}
    records: list[dict[str, Any]] = []

    for user_index, user in enumerate(users):
        for bch_index, (bch_name, code) in enumerate(codes.items()):
            rng = np.random.default_rng(
                seed + 100_003 * (user_index + 1) + 7_919 * (bch_index + 1)
            )
            message = rng.integers(0, 2, size=code.k, dtype=np.uint8)
            codeword = code.encode(message)
            if not code.is_codeword(codeword):
                raise RuntimeError(
                    f"Encoded codeword failed H*c=0 for {user}/{bch_name}"
                )
            secrets_in_memory[(user, bch_name)] = codeword

            for quantizer_name in quantizer_names:
                quantizer = quantizers[(user, quantizer_name)]
                helper = make_helper_record(
                    quantizer.template,
                    codeword,
                    user_id=user,
                    bch_name=bch_name,
                    quantizer_name=quantizer_name,
                )
                helpers[(user, bch_name, quantizer_name)] = helper

            records.append(
                {
                    "user_id_pseudonym": user,
                    "bch_config": bch_name,
                    "n": code.n,
                    "k": code.k,
                    "d": code.d,
                    "t": code.t,
                    "codeword_parity_check_passed": True,
                    "helper_records": len(quantizer_names),
                }
            )
    return helpers, secrets_in_memory, records


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #
def _frames_for_user(
    df: pd.DataFrame, user: str, split: str, features: list[str]
) -> tuple[pd.DataFrame, pd.DataFrame]:
    own = df["subject_pseudonym"] == user
    genuine = df.loc[own & (df["split"] == split)]
    impostor = df.loc[(~own) & (df["split"] == split)]
    return genuine, impostor


def evaluate_user_split(
    df: pd.DataFrame,
    features: list[str],
    user: str,
    split: str,
    code: BCHCode,
    quantizer: EnrolmentQuantizer,
    helper: HelperRecord,
    secret_codeword: np.ndarray,
) -> tuple[ReconstructionBatch, ReconstructionBatch, pd.DataFrame, pd.DataFrame]:
    genuine, impostor = _frames_for_user(df, user, split, features)
    X_genuine = feature_matrix(genuine, features)
    X_impostor = feature_matrix(impostor, features)
    template = quantizer.template
    genuine_batch = reconstruct_batch(
        code,
        helper,
        quantizer.transform_bits(X_genuine),
        template,
        secret_codeword,
    )
    impostor_batch = reconstruct_batch(
        code,
        helper,
        quantizer.transform_bits(X_impostor),
        template,
        secret_codeword,
    )
    return genuine_batch, impostor_batch, genuine, impostor


def _safe_std(values: np.ndarray) -> float:
    return float(np.std(values, ddof=1)) if values.size > 1 else float("nan")


def per_user_row(
    *,
    run_id: str,
    timestamp: str,
    split: str,
    quantizer_name: str,
    code: BCHCode,
    user: str,
    genuine: ReconstructionBatch,
    impostor: ReconstructionBatch,
) -> dict[str, Any]:
    genuine_rate = (
        genuine.n_success / genuine.n_attempts if genuine.n_attempts else float("nan")
    )
    impostor_rate = (
        impostor.n_success / impostor.n_attempts
        if impostor.n_attempts
        else float("nan")
    )
    return {
        "run_id": run_id,
        "timestamp": timestamp,
        "experiment_id": "E2",
        "split": split,
        "quantizer": quantizer_name,
        "bch_config": code.config.name,
        "n": code.n,
        "k": code.k,
        "d": code.d,
        "t": code.t,
        "user_id_pseudonym": user,
        "genuine_attempts": genuine.n_attempts,
        "genuine_successes": genuine.n_success,
        "genuine_success_rate": float(genuine_rate),
        "impostor_attempts": impostor.n_attempts,
        "impostor_successes": impostor.n_success,
        "impostor_rate": float(impostor_rate),
        "youden_j": float(genuine_rate - impostor_rate),
        "hamming_genuine_mean": float(np.mean(genuine.hamming)),
        "hamming_genuine_median": float(np.median(genuine.hamming)),
        "hamming_genuine_std": _safe_std(genuine.hamming),
        "hamming_impostor_mean": float(np.mean(impostor.hamming)),
        "hamming_impostor_median": float(np.median(impostor.hamming)),
        "hamming_impostor_std": _safe_std(impostor.hamming),
        "decoder_failures_genuine": genuine.n_decoder_failures,
        "decoder_failures_impostor": impostor.n_decoder_failures,
        "decoder_failure_rate_genuine": (
            genuine.n_decoder_failures / genuine.n_attempts
            if genuine.n_attempts
            else float("nan")
        ),
        "decoder_failure_rate_impostor": (
            impostor.n_decoder_failures / impostor.n_attempts
            if impostor.n_attempts
            else float("nan")
        ),
        "miscorrections_genuine": genuine.n_miscorrections,
        "miscorrections_impostor": impostor.n_miscorrections,
        "miscorrection_rate_genuine": (
            genuine.n_miscorrections / genuine.n_attempts
            if genuine.n_attempts
            else float("nan")
        ),
        "miscorrection_rate_impostor": (
            impostor.n_miscorrections / impostor.n_attempts
            if impostor.n_attempts
            else float("nan")
        ),
    }


def run_validation_sweep(
    df: pd.DataFrame,
    features: list[str],
    users: list[str],
    codes: Mapping[str, BCHCode],
    quantizers: Mapping[tuple[str, str], EnrolmentQuantizer],
    helpers: Mapping[tuple[str, str, str], HelperRecord],
    secrets_in_memory: Mapping[tuple[str, str], np.ndarray],
    quantizer_names: list[str],
    run_id: str,
    timestamp: str,
) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    for quantizer_name in quantizer_names:
        for bch_name, code in codes.items():
            started = time.perf_counter()
            for user in users:
                genuine, impostor, _g, _i = evaluate_user_split(
                    df,
                    features,
                    user,
                    "validation",
                    code,
                    quantizers[(user, quantizer_name)],
                    helpers[(user, bch_name, quantizer_name)],
                    secrets_in_memory[(user, bch_name)],
                )
                rows.append(
                    per_user_row(
                        run_id=run_id,
                        timestamp=timestamp,
                        split="validation",
                        quantizer_name=quantizer_name,
                        code=code,
                        user=user,
                        genuine=genuine,
                        impostor=impostor,
                    )
                )
            LOGGER.info(
                "Validation sweep %-17s %-15s done in %.2f s",
                quantizer_name,
                bch_name,
                time.perf_counter() - started,
            )
    return pd.DataFrame(rows)


def _mean_by_config(frame: pd.DataFrame) -> pd.DataFrame:
    grouped = (
        frame.groupby(["quantizer", "bch_config"], observed=True)
        .agg(
            genuine_success_rate=("genuine_success_rate", "mean"),
            impostor_rate=("impostor_rate", "mean"),
            youden_j=("youden_j", "mean"),
            genuine_success_median=("genuine_success_rate", "median"),
            impostor_rate_median=("impostor_rate", "median"),
            hamming_genuine_mean=("hamming_genuine_mean", "mean"),
            hamming_impostor_mean=("hamming_impostor_mean", "mean"),
            decoder_failure_rate_genuine=("decoder_failure_rate_genuine", "mean"),
            decoder_failure_rate_impostor=("decoder_failure_rate_impostor", "mean"),
            miscorrection_rate_genuine=("miscorrection_rate_genuine", "mean"),
            miscorrection_rate_impostor=("miscorrection_rate_impostor", "mean"),
            n=("n", "first"),
            k=("k", "first"),
            d=("d", "first"),
            t=("t", "first"),
            n_users=("user_id_pseudonym", "nunique"),
        )
        .reset_index()
    )
    return grouped


def select_configuration(
    validation: pd.DataFrame, config: Mapping[str, Any]
) -> dict[str, Any]:
    """Select one BCH configuration using validation data only."""
    primary = str(config["quantizer"]["primary"])
    table = _mean_by_config(validation[validation["quantizer"] == primary])
    if table.empty:
        raise RuntimeError("Validation sweep produced no primary-quantizer rows")

    min_genuine = float(config["bch"]["selection"]["min_genuine_success"])
    max_impostor = float(config["bch"]["selection"]["max_impostor_rate"])
    table = table.copy()
    table["defensible"] = (
        (table["genuine_success_rate"] >= min_genuine)
        & (table["impostor_rate"] <= max_impostor)
    )
    eligible = table[table["defensible"]]
    if not eligible.empty:
        ordered = eligible.sort_values(
            ["genuine_success_rate", "impostor_rate", "k"],
            ascending=[False, True, False],
            kind="mergesort",
        )
        selected = ordered.iloc[0]
        reason = (
            "highest validation genuine success among configurations meeting "
            "the pre-registered genuine >= 0.80 and impostor <= 0.01 thresholds"
        )
        defensible = True
    else:
        # No configuration meets the usability/security thresholds.  Freeze
        # the configuration with the strongest genuine reconstruction on
        # validation for a descriptive test run, then break ties by Youden J,
        # impostor rate and message length.  This does not make the
        # configuration defensible.
        ordered = table.sort_values(
            ["genuine_success_rate", "youden_j", "impostor_rate", "k"],
            ascending=[False, False, True, False],
            kind="mergesort",
        )
        selected = ordered.iloc[0]
        reason = (
            "NO defensible configuration: none met validation genuine >= 0.80 "
            "with impostor <= 0.01. The most informative fallback (highest "
            "validation genuine success, then highest Youden J, then lowest "
            "impostor rate, then largest k) is frozen only for a descriptive "
            "test run and is not claimed to be defensible."
        )
        defensible = False

    candidates = []
    for _, row in table.sort_values("k", ascending=False, kind="mergesort").iterrows():
        candidates.append(
            {
                "bch_config": row["bch_config"],
                "n": int(row["n"]),
                "k": int(row["k"]),
                "d": int(row["d"]),
                "t": int(row["t"]),
                "genuine_success_rate": float(row["genuine_success_rate"]),
                "impostor_rate": float(row["impostor_rate"]),
                "youden_j": float(row["youden_j"]),
                "hamming_genuine_mean": float(row["hamming_genuine_mean"]),
                "hamming_impostor_mean": float(row["hamming_impostor_mean"]),
                "decoder_failure_rate_genuine": float(
                    row["decoder_failure_rate_genuine"]
                ),
                "decoder_failure_rate_impostor": float(
                    row["decoder_failure_rate_impostor"]
                ),
                "miscorrection_rate_genuine": float(
                    row["miscorrection_rate_genuine"]
                ),
                "miscorrection_rate_impostor": float(
                    row["miscorrection_rate_impostor"]
                ),
                "defensible": bool(row["defensible"]),
            }
        )

    return {
        "selected_bch": str(selected["bch_config"]),
        "selected_n": int(selected["n"]),
        "selected_k": int(selected["k"]),
        "selected_d": int(selected["d"]),
        "selected_t": int(selected["t"]),
        "quantizer": primary,
        "defensible": bool(defensible),
        "reason": reason,
        "rule": {
            "min_genuine_success": min_genuine,
            "max_impostor_rate": max_impostor,
            "fit_split": "validation (session 4)",
            "test_used_for_selection": False,
            "fallback_order": list(config["bch"]["selection"]["fallback_order"]),
        },
        "candidates": candidates,
    }


# --------------------------------------------------------------------------- #
# Raw results and latency
# --------------------------------------------------------------------------- #
def build_raw_frame(
    df: pd.DataFrame,
    features: list[str],
    user: str,
    split: str,
    code: BCHCode,
    quantizer_name: str,
    quantizer: EnrolmentQuantizer,
    helper: HelperRecord,
    secret_codeword: np.ndarray,
    run_id: str,
    timestamp: str,
) -> pd.DataFrame:
    genuine_batch, impostor_batch, genuine, impostor = evaluate_user_split(
        df,
        features,
        user,
        split,
        code,
        quantizer,
        helper,
        secret_codeword,
    )

    frames = []
    for label, batch, frame in (
        ("genuine", genuine_batch, genuine),
        ("impostor", impostor_batch, impostor),
    ):
        frames.append(
            pd.DataFrame(
                {
                    "run_id": run_id,
                    "timestamp": timestamp,
                    "experiment_id": "E2",
                    "user_id_pseudonym": user,
                    "source_subject_pseudonym": frame["subject_pseudonym"].to_numpy(),
                    "session_id": frame["sessionIndex"].astype(int).to_numpy(),
                    "trial_id": frame["rep"].astype(int).to_numpy(),
                    "split": split,
                    "label": label,
                    "bch_config": code.config.name,
                    "quantizer": quantizer_name,
                    "n": code.n,
                    "k": code.k,
                    "d": code.d,
                    "t": code.t,
                    "hamming_distance": batch.hamming,
                    "reconstruction_success": batch.success,
                    "decoder_status": batch.status,
                    "corrected_errors": batch.errors,
                    "miscorrection": (batch.errors >= 0) & ~batch.success,
                    "latency_ms": np.nan,
                    "notes": "",
                    "_row_id": frame.index.to_numpy(),
                }
            )
        )
    return pd.concat(frames, ignore_index=True)


def measure_latency_samples(
    raw: pd.DataFrame,
    df: pd.DataFrame,
    features: list[str],
    code: BCHCode,
    quantizers: Mapping[tuple[str, str], EnrolmentQuantizer],
    helpers: Mapping[tuple[str, str, str], HelperRecord],
    secrets_in_memory: Mapping[tuple[str, str], np.ndarray],
    config: Mapping[str, Any],
) -> dict[str, Any]:
    """Measure per-attempt reconstruction latency on a deterministic sample."""
    n_per_class = int(config["evaluation"]["latency_samples_per_user_class"])
    warmup = int(config["evaluation"]["latency_warmup_attempts"])

    sample_indices: list[int] = []
    for _key, group in raw.groupby(
        ["split", "label", "user_id_pseudonym"], observed=True, sort=False
    ):
        sample_indices.extend(group.index[:n_per_class].to_list())

    # Warm-up decode calls are excluded from the measurements.
    warmup_bits = np.zeros((1, code.n), dtype=np.uint8)
    for _ in range(warmup):
        code.decode_one(warmup_bits)

    latencies: list[float] = []
    for index in sample_indices:
        row = raw.loc[index]
        user = str(row["user_id_pseudonym"])
        quantizer = quantizers[(user, str(row["quantizer"]))]
        helper = helpers[(user, code.config.name, str(row["quantizer"]))]
        secret_codeword = secrets_in_memory[(user, code.config.name)]
        X = df.loc[[int(row["_row_id"])], features].to_numpy(dtype=float)
        bits = quantizer.transform_bits(X)
        z = np.bitwise_xor(bits, helper.parity_bits.reshape(1, -1))
        started = time.perf_counter()
        decoded, errors = code.decode_one(z[0])
        success = bool(np.array_equal(decoded, secret_codeword))
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if success != bool(row["reconstruction_success"]):
            raise RuntimeError(
                "Latency sample reconstruction disagrees with batch evaluation"
            )
        raw.at[index, "latency_ms"] = elapsed_ms
        latencies.append(elapsed_ms)

    values = np.asarray(latencies, dtype=float)
    return {
        "n_samples": int(values.size),
        "median_ms": float(np.median(values)),
        "p95_ms": float(np.percentile(values, 95)),
        "mean_ms": float(np.mean(values)),
        "min_ms": float(np.min(values)),
        "max_ms": float(np.max(values)),
        "warmup_attempts": warmup,
        "note": (
            "Per-attempt XOR + BCH decode + exact comparison; quantization and "
            "batch/DataFrame overhead are excluded. Success rates use all attempts."
        ),
    }


# --------------------------------------------------------------------------- #
# Aggregation
# --------------------------------------------------------------------------- #
def aggregate_long(
    user_metrics: pd.DataFrame,
    config: Mapping[str, Any],
) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    n_resamples = int(config["evaluation"]["bootstrap_resamples"])
    confidence = float(config["evaluation"]["confidence_level"])
    seed = int(config["project"]["seed"])
    for (quantizer, bch_name, split), group in user_metrics.groupby(
        ["quantizer", "bch_config", "split"], observed=True
    ):
        for metric_index, metric in enumerate(QUANTIZER_METRICS):
            values = group[metric].to_numpy(dtype=float)
            values = values[np.isfinite(values)]
            if values.size == 0:
                continue
            ci = bootstrap_ci(
                values,
                n_resamples=n_resamples,
                confidence=confidence,
                seed=seed + metric_index + 1,
            )
            rows.append(
                {
                    "run_id": str(group["run_id"].iloc[0]),
                    "experiment_id": "E2",
                    "quantizer": quantizer,
                    "bch_config": bch_name,
                    "split": split,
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
            )
    return pd.DataFrame(rows)


def pooled_summary(raw: pd.DataFrame) -> dict[str, Any]:
    genuine = raw[raw["label"] == "genuine"]
    impostor = raw[raw["label"] == "impostor"]
    return {
        "genuine_attempts": int(len(genuine)),
        "genuine_successes": int(genuine["reconstruction_success"].sum()),
        "genuine_success_rate": float(genuine["reconstruction_success"].mean()),
        "impostor_attempts": int(len(impostor)),
        "impostor_successes": int(impostor["reconstruction_success"].sum()),
        "impostor_rate": float(impostor["reconstruction_success"].mean()),
        "hamming_genuine_mean": float(genuine["hamming_distance"].mean()),
        "hamming_genuine_median": float(genuine["hamming_distance"].median()),
        "hamming_genuine_std": float(genuine["hamming_distance"].std(ddof=1)),
        "hamming_impostor_mean": float(impostor["hamming_distance"].mean()),
        "hamming_impostor_median": float(impostor["hamming_distance"].median()),
        "hamming_impostor_std": float(impostor["hamming_distance"].std(ddof=1)),
        "decoder_failures_genuine": int((genuine["decoder_status"] == "uncorrectable").sum()),
        "decoder_failures_impostor": int((impostor["decoder_status"] == "uncorrectable").sum()),
        "miscorrections_genuine": int(genuine["miscorrection"].sum()),
        "miscorrections_impostor": int(impostor["miscorrection"].sum()),
    }


# --------------------------------------------------------------------------- #
# Integrity checks
# --------------------------------------------------------------------------- #
FORBIDDEN_COLUMN_TOKENS = (
    "codeword",
    "helper",
    "parity",
    "template_bits",
    "secret",
    "message_bits",
    "reconstructed_bits",
    "w_bits",
    "c_bits",
    "p_bits",
)


def check_raw_columns(path: str | Path) -> dict[str, Any]:
    path = _resolve(path)
    columns = list(pd.read_csv(path, nrows=0).columns)
    hits = [
        column
        for column in columns
        if any(token in column.lower() for token in FORBIDDEN_COLUMN_TOKENS)
    ]
    return {
        "path": str(path.relative_to(PROJECT_ROOT))
        if path.is_relative_to(PROJECT_ROOT)
        else str(path),
        "columns": columns,
        "forbidden_columns": hits,
        "passed": len(hits) == 0,
    }


def check_pseudonyms(frame: pd.DataFrame) -> bool:
    for column in ("user_id_pseudonym", "source_subject_pseudonym"):
        if column not in frame:
            continue
        values = frame[column].astype(str)
        if not values.str.fullmatch(r"U\d{3}").all():
            return False
    return True


def check_raw_counts(raw: pd.DataFrame) -> dict[str, Any]:
    counts = {
        "rows": int(len(raw)),
        "validation_genuine": int(
            ((raw["split"] == "validation") & (raw["label"] == "genuine")).sum()
        ),
        "validation_impostor": int(
            ((raw["split"] == "validation") & (raw["label"] == "impostor")).sum()
        ),
        "test_genuine": int(
            ((raw["split"] == "test") & (raw["label"] == "genuine")).sum()
        ),
        "test_impostor": int(
            ((raw["split"] == "test") & (raw["label"] == "impostor")).sum()
        ),
    }
    expected = {
        "rows": 650_250,
        "validation_genuine": 2_550,
        "validation_impostor": 127_500,
        "test_genuine": 10_200,
        "test_impostor": 510_000,
    }
    return {
        **counts,
        "expected": expected,
        "passed": counts == expected,
    }


# --------------------------------------------------------------------------- #
# Main experiment
# --------------------------------------------------------------------------- #
def run_experiment(config_path: str | Path) -> dict[str, Any]:
    config, base_config = load_e2_config(config_path)
    seed = int(config["project"]["seed"])
    run_start = datetime.now(timezone.utc)
    run_id = f"E2_{run_start.strftime('%Y%m%dT%H%M%SZ')}_{secrets.token_hex(3)}"
    timestamp = run_start.isoformat()
    timings: dict[str, float] = {}
    experiment_start = time.perf_counter()

    log_path = setup_logging(config["output"]["log_file"])
    LOGGER.info("Starting E2 fuzzy reconstruction (run_id=%s)", run_id)
    LOGGER.info("Project root: %s", PROJECT_ROOT)
    LOGGER.info("E2 config: %s", Path(config_path).resolve())
    LOGGER.info(
        "Base E1 config: %s | shared seed: %d",
        config["project"]["base_config"],
        seed,
    )
    LOGGER.warning(
        "E2 uses the frozen E1 quantizer. If its template is constant, the "
        "code-offset helper data reveals the codeword and reconstruction must "
        "not be interpreted as secret recovery."
    )

    e1_snapshot = snapshot_e1_outputs()
    LOGGER.info("Snapshotted %d existing E1 output files", len(e1_snapshot))

    # ---------------------------------------------------------------- dataset
    started = time.perf_counter()
    df, features, users, dataset_report, split_summary = prepare_dataset(config)
    timings["dataset_and_split_s"] = time.perf_counter() - started

    # ------------------------------------------------------------------ codes
    started = time.perf_counter()
    codes = build_codes(parse_bch_configs(config))
    timings["bch_build_s"] = time.perf_counter() - started
    for name, code in codes.items():
        LOGGER.info(
            "BCH %-15s n=%d k=%2d d=%2d t=%2d | lookup=%s patterns | %.2f s",
            name,
            code.n,
            code.k,
            code.d,
            code.t,
            f"{code._lookup_patterns:,}",
            code._lookup_seconds,
        )
    LOGGER.info("n = 31 is supported natively by galois; no padding or remapping")

    # -------------------------------------------------------------- quantizers
    started = time.perf_counter()
    quantizers, quantizer_metadata = fit_quantizers(df, features, users, config)
    timings["quantizer_fit_s"] = time.perf_counter() - started
    q_frame = pd.DataFrame(quantizer_metadata)
    for name, group in q_frame.groupby("quantizer", observed=True):
        LOGGER.info(
            "Quantizer %-15s template ones min/max=%d/%d | constant=%s | "
            "mean bit agreement=%.4f",
            name,
            int(group["template_ones"].min()),
            int(group["template_ones"].max()),
            bool(group["is_constant_template"].all()),
            float(group["mean_bit_agreement"].mean()),
        )

    # --------------------------------------------------------------- enrolment
    started = time.perf_counter()
    helpers, secrets_in_memory, enrolment_records = prepare_enrolment(
        df, features, users, codes, quantizers, config
    )
    timings["enrolment_s"] = time.perf_counter() - started
    LOGGER.info(
        "Enrolment complete: %d users x %d codes x 2 quantizers; "
        "all codewords passed H*c=0",
        len(users),
        len(codes),
    )

    # -------------------------------------------------------- validation sweep
    started = time.perf_counter()
    quantizer_names = [
        str(config["quantizer"]["primary"]),
        str(config["quantizer"]["diagnostic"]),
    ]
    validation = run_validation_sweep(
        df,
        features,
        users,
        codes,
        quantizers,
        helpers,
        secrets_in_memory,
        quantizer_names,
        run_id,
        timestamp,
    )
    timings["validation_sweep_s"] = time.perf_counter() - started

    # -------------------------------------------------------------- selection
    started = time.perf_counter()
    selection = select_configuration(validation, config)
    selection["selected_at_utc"] = datetime.now(timezone.utc).isoformat()
    selection["test_evaluated_at_selection"] = False
    selection_path = _resolve(config["output"]["selection_json"])
    selection_path.parent.mkdir(parents=True, exist_ok=True)
    with open(selection_path, "w", encoding="utf-8") as handle:
        json.dump(selection, handle, indent=2, default=_json_default)
    timings["selection_s"] = time.perf_counter() - started
    LOGGER.info(
        "Frozen configuration (validation only): %s (k=%d, t=%d), "
        "defensible=%s",
        selection["selected_bch"],
        selection["selected_k"],
        selection["selected_t"],
        selection["defensible"],
    )
    LOGGER.info("Selection rationale: %s", selection["reason"])

    # ------------------------------------------------------------- test (once)
    started = time.perf_counter()
    selected_name = selection["selected_bch"]
    selected_code = codes[selected_name]
    primary_quantizer = str(config["quantizer"]["primary"])
    selected_validation = validation[
        (validation["quantizer"] == primary_quantizer)
        & (validation["bch_config"] == selected_name)
    ].set_index("user_id_pseudonym")

    test_rows: list[dict[str, Any]] = []
    raw_frames: list[pd.DataFrame] = []
    for user in users:
        for split in SPLIT_ORDER:
            genuine, impostor, _g, _i = evaluate_user_split(
                df,
                features,
                user,
                split,
                selected_code,
                quantizers[(user, primary_quantizer)],
                helpers[(user, selected_name, primary_quantizer)],
                secrets_in_memory[(user, selected_name)],
            )
            row = per_user_row(
                run_id=run_id,
                timestamp=timestamp,
                split=split,
                quantizer_name=primary_quantizer,
                code=selected_code,
                user=user,
                genuine=genuine,
                impostor=impostor,
            )
            if split == "validation":
                expected = selected_validation.loc[user]
                for metric in (
                    "genuine_success_rate",
                    "impostor_rate",
                    "hamming_genuine_mean",
                    "hamming_impostor_mean",
                ):
                    if not np.isclose(
                        row[metric], float(expected[metric]), rtol=0, atol=1e-12
                    ):
                        raise RuntimeError(
                            f"Selected-config validation mismatch for {user}/{metric}"
                        )
            else:
                test_rows.append(row)
            raw_frames.append(
                build_raw_frame(
                    df,
                    features,
                    user,
                    split,
                    selected_code,
                    primary_quantizer,
                    quantizers[(user, primary_quantizer)],
                    helpers[(user, selected_name, primary_quantizer)],
                    secrets_in_memory[(user, selected_name)],
                    run_id,
                    timestamp,
                )
            )
    raw = pd.concat(raw_frames, ignore_index=True)
    timings["test_evaluation_s"] = time.perf_counter() - started
    LOGGER.info(
        "Test evaluated once for frozen %s: %d attempts",
        selected_name,
        len(raw),
    )

    # ---------------------------------------------------------------- latency
    started = time.perf_counter()
    latency = measure_latency_samples(
        raw,
        df,
        features,
        selected_code,
        quantizers,
        helpers,
        secrets_in_memory,
        config,
    )
    timings["latency_s"] = time.perf_counter() - started
    LOGGER.info(
        "Latency sample: n=%d, median=%.4f ms, P95=%.4f ms",
        latency["n_samples"],
        latency["median_ms"],
        latency["p95_ms"],
    )

    # ------------------------------------------------------------------ export
    started = time.perf_counter()
    raw_path = _resolve(config["output"]["raw_scores"])
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    raw_to_write = raw.drop(columns=["_row_id"])
    raw_to_write.to_csv(raw_path, index=False, float_format="%.6g")
    LOGGER.info("Raw per-attempt results written to %s (%d rows)", raw_path, len(raw))

    test_frame = pd.DataFrame(test_rows)
    all_user_metrics = pd.concat([validation, test_frame], ignore_index=True)
    user_path = _resolve(config["output"]["user_metrics"])
    user_path.parent.mkdir(parents=True, exist_ok=True)
    all_user_metrics.sort_values(
        ["quantizer", "bch_config", "split", "user_id_pseudonym"],
        kind="mergesort",
    ).to_csv(user_path, index=False, float_format="%.10g")
    LOGGER.info("Per-user metrics written to %s (%d rows)", user_path, len(all_user_metrics))

    # Parameter comparison (validation, all configs/quantizers; test for frozen).
    comparison = _mean_by_config(validation)
    comparison["selected"] = (
        (comparison["quantizer"] == primary_quantizer)
        & (comparison["bch_config"] == selected_name)
    )
    comparison["defensible"] = False
    for row in selection["candidates"]:
        mask = (
            (comparison["quantizer"] == primary_quantizer)
            & (comparison["bch_config"] == row["bch_config"])
        )
        comparison.loc[mask, "defensible"] = bool(row["defensible"])

    test_group = test_frame.groupby(["quantizer", "bch_config"], observed=True).agg(
        test_genuine_success_rate=("genuine_success_rate", "mean"),
        test_impostor_rate=("impostor_rate", "mean"),
        test_youden_j=("youden_j", "mean"),
        test_hamming_genuine_mean=("hamming_genuine_mean", "mean"),
        test_hamming_impostor_mean=("hamming_impostor_mean", "mean"),
        test_decoder_failure_rate_genuine=("decoder_failure_rate_genuine", "mean"),
        test_decoder_failure_rate_impostor=("decoder_failure_rate_impostor", "mean"),
        test_miscorrection_rate_genuine=("miscorrection_rate_genuine", "mean"),
        test_miscorrection_rate_impostor=("miscorrection_rate_impostor", "mean"),
    ).reset_index()
    comparison = comparison.merge(
        test_group, on=["quantizer", "bch_config"], how="left"
    )
    comparison_path = _resolve(config["output"]["parameter_comparison"])
    comparison.to_csv(comparison_path, index=False, float_format="%.10g")
    LOGGER.info("Parameter comparison written to %s", comparison_path)

    aggregate = aggregate_long(all_user_metrics, config)
    aggregate_path = _resolve(config["output"]["aggregate_metrics"])
    aggregate.to_csv(aggregate_path, index=False, float_format="%.10g")
    LOGGER.info("Aggregate metrics written to %s (%d rows)", aggregate_path, len(aggregate))
    timings["export_s"] = time.perf_counter() - started

    # ------------------------------------------------------------------ figures
    started = time.perf_counter()
    from . import e2_plots

    figures_dir = _resolve(config["output"]["figures_dir"])
    figures_dir.mkdir(parents=True, exist_ok=True)
    figure_paths = {
        "hamming_distance": e2_plots.plot_hamming_distances(
            raw, figures_dir / "E2_hamming_distance.png"
        ),
        "reconstruction_success": e2_plots.plot_genuine_success(
            comparison, figures_dir / "E2_reconstruction_success.png"
        ),
        "impostor_reconstruction": e2_plots.plot_impostor_rate(
            comparison, figures_dir / "E2_impostor_reconstruction.png"
        ),
        "parameter_comparison": e2_plots.plot_parameter_comparison(
            comparison, figures_dir / "E2_parameter_comparison.png"
        ),
        "latency": e2_plots.plot_latency(
            raw, figures_dir / "E2_latency.png"
        ),
    }
    timings["figures_s"] = time.perf_counter() - started
    for name, path in figure_paths.items():
        LOGGER.info("Figure %-24s -> %s", name, path)

    # ------------------------------------------------------------- integrity
    integrity_raw = check_raw_columns(raw_path)
    integrity_counts = check_raw_counts(raw_to_write)
    integrity_pseudonyms = check_pseudonyms(raw_to_write)
    integrity_e1 = verify_e1_outputs(e1_snapshot)
    dataset_hash_after = file_sha256(_resolve(config["dataset"]["path"]))
    integrity_dataset = dataset_hash_after == str(
        config["dataset"]["expected_sha256"]
    ).lower()
    LOGGER.info("E1 outputs unchanged: %s", integrity_e1["unchanged"])
    LOGGER.info("Dataset SHA-256 unchanged: %s", integrity_dataset)
    LOGGER.info("Raw column secret check: %s", integrity_raw["passed"])
    LOGGER.info("Raw count check: %s", integrity_counts["passed"])
    LOGGER.info("Pseudonym check: %s", integrity_pseudonyms)

    # ------------------------------------------------------------ summary/json
    started = time.perf_counter()
    validation_primary = comparison[comparison["quantizer"] == primary_quantizer]
    diagnostic = comparison[comparison["quantizer"] != primary_quantizer]
    test_primary = test_frame[test_frame["quantizer"] == primary_quantizer]
    pooled = pooled_summary(raw[raw["split"] == "test"])

    selected_validation_row = validation_primary[
        validation_primary["bch_config"] == selected_name
    ].iloc[0]
    test_summary = {
        "bch_config": selected_name,
        "n": int(selected_validation_row["n"]),
        "k": int(selected_validation_row["k"]),
        "d": int(selected_validation_row["d"]),
        "t": int(selected_validation_row["t"]),
        "genuine_success_rate_macro": float(
            test_primary["genuine_success_rate"].mean()
        ),
        "impostor_rate_macro": float(test_primary["impostor_rate"].mean()),
        "youden_j_macro": float(test_primary["youden_j"].mean()),
        "hamming_genuine_mean": float(test_primary["hamming_genuine_mean"].mean()),
        "hamming_impostor_mean": float(test_primary["hamming_impostor_mean"].mean()),
        "decoder_failure_rate_genuine": float(
            test_primary["decoder_failure_rate_genuine"].mean()
        ),
        "decoder_failure_rate_impostor": float(
            test_primary["decoder_failure_rate_impostor"].mean()
        ),
        "miscorrection_rate_genuine": float(
            test_primary["miscorrection_rate_genuine"].mean()
        ),
        "miscorrection_rate_impostor": float(
            test_primary["miscorrection_rate_impostor"].mean()
        ),
        "pooled": pooled,
        "latency": latency,
    }
    summary = {
        "run": {
            "run_id": run_id,
            "experiment_id": "E2",
            "started_utc": run_start.isoformat(),
            "finished_utc": datetime.now(timezone.utc).isoformat(),
            "seed": seed,
            "config_path": str(Path(config_path).resolve()),
            "base_config_path": str(
                (_resolve(config["project"]["base_config"])).resolve()
            ),
            "log_path": str(log_path),
            "git_commit": _git_commit(),
        },
        "dataset": dataset_report,
        "split": split_summary,
        "config": config,
        "environment": _environment_with_e2_packages(),
        "bch": {
            "library": "galois",
            "library_version": importlib.metadata.version("galois"),
            "n_supported_natively": True,
            "mapping": "none: BCH length n=31 equals the 31-bit behavioural word",
            "decoder": (
                "in-repo syndrome-table bounded-distance decoder; "
                "cross-checked against galois in pytest"
            ),
            "configurations": {
                name: code.metadata() for name, code in codes.items()
            },
            "enrolment_records": enrolment_records,
        },
        "quantizers": {
            "primary": primary_quantizer,
            "diagnostic": str(config["quantizer"]["diagnostic"]),
            "metadata": quantizer_metadata,
            "primary_template_finding": (
                "all 51 E1 median/>=/tie-1 templates are all ones; the strict "
                "diagnostic produces all-zero templates. In both cases the "
                "template is constant across users."
            ),
        },
        "selection": selection,
        "validation": {
            "primary": validation_primary.drop(
                columns=["run_id"], errors="ignore"
            ).to_dict("records"),
            "diagnostic": diagnostic.drop(
                columns=["run_id"], errors="ignore"
            ).to_dict("records"),
        },
        "test": test_summary,
        "integrity": {
            "e1_outputs": integrity_e1,
            "dataset_sha256_unchanged": bool(integrity_dataset),
            "raw_columns_no_secrets": integrity_raw,
            "raw_counts": integrity_counts,
            "pseudonymous_ids_only": bool(integrity_pseudonyms),
        },
        "timings": timings,
        "outputs": {
            "raw_scores": str(raw_path),
            "user_metrics": str(user_path),
            "parameter_comparison": str(comparison_path),
            "aggregate_metrics": str(aggregate_path),
            "selection_json": str(selection_path),
            "figures": {name: str(path) for name, path in figure_paths.items()},
        },
        "guardrails": [
            "E2 measures fuzzy reconstruction only; it does not validate the "
            "full QPriv-ZTA framework, ZKP, ML-KEM or ML-DSA.",
            "The formal test evaluation uses the frozen E1 quantizer and the "
            "configuration selected on validation only.",
            "A constant enrolled template makes the code-offset helper data "
            "reveal the codeword (P = w XOR c with constant w); reconstruction "
            "success must not be presented as secret recovery.",
            "Decoder status is not success: success requires an exact codeword "
            "match. Miscorrections are counted separately.",
            "The CMU dataset is fixed-password typing, not continuous free-text "
            "authentication.",
        ],
    }
    timings["total_s"] = time.perf_counter() - experiment_start
    summary_path = _resolve(config["output"]["summary_json"])
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with open(summary_path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, default=_json_default)
    env_path = _resolve(config["output"]["logs_dir"]) / "E2_environment.json"
    with open(env_path, "w", encoding="utf-8") as handle:
        json.dump(summary["environment"], handle, indent=2, default=_json_default)
    timings_df = pd.DataFrame(
        [
            {"run_id": run_id, "stage": stage, "seconds": value}
            for stage, value in timings.items()
        ]
    )
    timings_df.to_csv(
        _resolve(config["output"]["logs_dir"]) / "E2_timings.csv",
        index=False,
        float_format="%.6f",
    )
    timings["summary_export_s"] = time.perf_counter() - started
    LOGGER.info("Summary written to %s", summary_path)

    # ------------------------------------------------------------------ report
    report_path = e2_plots.write_report(
        summary,
        validation_primary,
        diagnostic,
        test_summary,
        _resolve(config["output"]["report"]),
    )
    LOGGER.info("Report written to %s", report_path)

    LOGGER.info("-" * 78)
    LOGGER.info(
        "RESULT | %s | validation genuine=%.4f impostor=%.4f | "
        "test genuine=%.4f impostor=%.4f",
        selected_name,
        float(selected_validation_row["genuine_success_rate"]),
        float(selected_validation_row["impostor_rate"]),
        test_summary["genuine_success_rate_macro"],
        test_summary["impostor_rate_macro"],
    )
    LOGGER.info(
        "Defensible configuration: %s | latency median=%.4f ms P95=%.4f ms",
        selection["defensible"],
        latency["median_ms"],
        latency["p95_ms"],
    )
    LOGGER.info("-" * 78)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run QPriv-ZTA Experiment E2")
    parser.add_argument(
        "--config",
        default=str(PROJECT_ROOT / "configs" / "config_e2.yaml"),
        help="Path to the E2 YAML configuration",
    )
    args = parser.parse_args()
    with warnings.catch_warnings():
        warnings.simplefilter("default")
        run_experiment(args.config)


if __name__ == "__main__":
    main()
