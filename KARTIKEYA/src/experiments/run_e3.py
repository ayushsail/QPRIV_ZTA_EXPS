"""Execute QPriv-ZTA Experiment E3 (entropy estimation).

Run from the project root::

    python -m src.experiments.run_e3 --config configs/config_e3.yaml

The run reuses the frozen E1 dataset, split and 31-bit quantizer, measures
marginal/joint/conditional entropy and dependence, and runs a budgeted
exact-word guessing experiment with auxiliary users only.  No target test
attempt is used to fit an attacker, and no raw timing trace or bit-string is
exported.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import logging
import re
import secrets
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import numpy as np
import pandas as pd
import yaml

from ..data_loader import (
    DatasetValidationError,
    file_md5,
    file_sha256,
    load_dataset,
    pseudonymize_subjects,
    resolve_feature_columns,
    validate_dataset,
)
from ..entropy.pipeline import (
    Representation,
    aggregate_metrics_frame,
    bit_distribution_frame,
    build_representation,
    conditional_entropy_frame,
    correlation_outputs,
    joint_entropy_frame,
    per_bit_entropy_frame,
    run_guessing_experiment,
    session_stability_frame,
    session_summary_frame,
    user_entropy_frame,
)
from ..run_e1 import environment_report
from ..split_dataset import (
    attach_split,
    build_split_manifest,
    session_to_split,
    validate_split_manifest,
)
from . import e3_plots
from .e3_report import write_report

PROJECT_ROOT = Path(__file__).resolve().parents[2]
LOGGER = logging.getLogger("qpriv.e3")
EXPERIMENT_ID = "E3"

FROZEN_OUTPUT_GLOBS = (
    "results/E1_*",
    "results/processed/E1_*",
    "results/raw/E1_*",
    "figures/E1_*",
    "logs/E1_*",
    "results/E2_*",
    "results/processed/E2_*",
    "results/raw/E2_*",
    "figures/E2_*",
    "logs/E2_*",
    "configs/subject_pseudonym_map.csv",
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


def load_e3_config(path: str | Path) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Merge the E3 overrides over the frozen E1 config."""
    config_path = Path(path)
    raw_text = config_path.read_text(encoding="utf-8")
    overrides = yaml.safe_load(raw_text)
    if not isinstance(overrides, dict):
        raise ValueError("config_e3.yaml did not produce a mapping")
    base_rel = overrides.get("project", {}).get("base_config")
    if not base_rel:
        raise ValueError("config_e3.yaml must set project.base_config")
    base_path = _resolve(base_rel)
    with open(base_path, "r", encoding="utf-8") as handle:
        base = yaml.safe_load(handle)
    if not isinstance(base, dict):
        raise ValueError("base config did not produce a mapping")
    config = deep_merge(base, overrides)
    config["output"] = dict(overrides["output"])
    config["project"]["experiment_id"] = EXPERIMENT_ID
    config["project"]["base_config"] = str(base_path.relative_to(PROJECT_ROOT))
    validate_e3_config(config)
    config_hash = hashlib.sha256(
        (raw_text + "\n" + json.dumps(base, sort_keys=True, default=str)).encode("utf-8")
    ).hexdigest()
    return config, base, config_hash


def validate_e3_config(config: Mapping[str, Any]) -> None:
    dataset = config["dataset"]
    split = config["split"]
    quantization = config["quantization"]
    quantizer = config["quantizer"]
    entropy = config["entropy"]
    guess = config["guess"]

    if int(dataset["n_features"]) != 31:
        raise ValueError("E3 is fixed to the 31 CMU timing features")
    if int(quantization["n_bits"]) != 31:
        raise ValueError("E3 is fixed to the 31-bit E1 representation")
    if ">=" not in str(quantization["bit_rule"]):
        raise ValueError("The frozen E1 bit rule must use '>='")
    if list(split["enrolment_sessions"]) != [1, 2, 3]:
        raise ValueError("Frozen enrolment sessions must be 1-3")
    if list(split["validation_sessions"]) != [4]:
        raise ValueError("Frozen validation session must be 4")
    if list(split["test_sessions"]) != [5, 6, 7, 8]:
        raise ValueError("Frozen test sessions must be 5-8")

    if str(quantizer["primary"]) != "median_ge_tie1":
        raise ValueError("E3 must reuse the frozen E1 quantizer")
    if str(quantizer["bit_rule"]) != "ge" or int(quantizer["majority_tie"]) != 1:
        raise ValueError("E3 quantizer must be 'ge' with tie->1")

    if not 0.5 < float(entropy["confidence_level"]) < 1.0:
        raise ValueError("entropy.confidence_level must be in (0.5, 1)")
    for key in ("bootstrap_resamples", "joint_bootstrap_resamples"):
        if int(entropy[key]) <= 0:
            raise ValueError(f"entropy.{key} must be positive")
    if int(entropy["min_entropy_base"]) != 2:
        raise ValueError("E3 reports min-entropy in bits")

    budgets = [int(value) for value in guess["budgets"]]
    if budgets != sorted(set(budgets)) or min(budgets) < 1:
        raise ValueError("guess.budgets must be distinct positive ascending values")
    if int(guess["max_budget"]) != max(budgets):
        raise ValueError("guess.max_budget must equal the largest budget")
    if list(guess["targets"]) != ["template", "attempt"]:
        raise ValueError("E3 targets must be template and attempt")
    known = {
        "S0_aux_only",
        "S1_public_quantizer",
        "S2_task_metadata",
        "S3_target_template",
    }
    unknown = set(guess["scenarios"]) - known
    if unknown:
        raise ValueError(f"Unknown side-information scenarios: {sorted(unknown)}")
    if "S0_aux_only" not in guess["scenarios"]:
        raise ValueError("S0_aux_only is required as the baseline")

    for key, value in config["output"].items():
        path = str(value).replace("\\", "/")
        if key == "figures_dir":
            if path.rstrip("/") != "figures":
                raise ValueError("E3 figures_dir must be 'figures'")
        elif key == "logs_dir":
            if path.rstrip("/") != "logs":
                raise ValueError("E3 logs_dir must be 'logs'")
        elif not (
            path.startswith("results/raw/E3")
            or path.startswith("results/processed/E3")
            or path.startswith("results/E3")
            or path.startswith("logs/E3")
        ):
            raise ValueError(f"Unexpected E3 output path for {key}: {value}")


# --------------------------------------------------------------------------- #
# Logging, hashing and integrity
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


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_frozen_outputs() -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for pattern in FROZEN_OUTPUT_GLOBS:
        for path in sorted(PROJECT_ROOT.glob(pattern)):
            if path.is_file():
                snapshot[str(path.relative_to(PROJECT_ROOT)).replace("\\", "/")] = hash_file(path)
    return snapshot


def verify_frozen_outputs(before: Mapping[str, str]) -> dict[str, Any]:
    after = snapshot_frozen_outputs()
    changed = sorted(
        key for key in set(before) | set(after) if before.get(key) != after.get(key)
    )
    return {
        "checked_files": len(before),
        "unchanged": len(changed) == 0,
        "changed_files": changed,
    }


def _git_commit() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        value = result.stdout.strip()
        return value if value else "unavailable"
    except Exception:  # pragma: no cover - environment dependent
        return "unavailable"


def _package_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    for package in (
        "numpy",
        "pandas",
        "scipy",
        "scikit-learn",
        "matplotlib",
        "PyYAML",
        "pytest",
        "psutil",
    ):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = "not installed"
    return versions


def environment_with_e3_packages() -> dict[str, Any]:
    env = environment_report()
    packages = dict(env.get("packages", {}))
    packages.update(_package_versions())
    env["packages"] = packages
    env["git_commit"] = _git_commit()
    return env


def run_test_suite(config: Mapping[str, Any]) -> dict[str, Any]:
    """Execute the suite and capture the real pass/fail counts."""
    evaluation = config["evaluation"]
    if not bool(evaluation.get("run_test_suite", True)):
        return {"executed": False, "reason": "disabled by config"}
    test_log = _resolve(evaluation.get("test_log", "logs/E3_tests.log"))
    test_log.parent.mkdir(parents=True, exist_ok=True)
    paths = [str(value) for value in evaluation.get("test_paths", ["tests"])]
    command = [sys.executable, "-m", "pytest", *paths, "-q"]
    started = time.perf_counter()
    result = subprocess.run(
        command,
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed = time.perf_counter() - started
    output = (result.stdout or "") + (result.stderr or "")
    test_log.write_text(output, encoding="utf-8")
    passed = re.search(r"(\d+) passed", output)
    failed = re.search(r"(\d+) failed", output)
    skipped = re.search(r"(\d+) skipped", output)
    errors = re.search(r"(\d+) error", output)
    return {
        "executed": True,
        "command": " ".join(command),
        "returncode": int(result.returncode),
        "passed": int(passed.group(1)) if passed else 0,
        "failed": int(failed.group(1)) if failed else 0,
        "skipped": int(skipped.group(1)) if skipped else 0,
        "errors": int(errors.group(1)) if errors else 0,
        "wall_time_s": float(elapsed),
        "log": str(test_log.relative_to(PROJECT_ROOT)).replace("\\", "/"),
        "summary_line": output.strip().splitlines()[-1] if output.strip() else "",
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
            "E1 subject pseudonym map not found; E3 uses the deterministic "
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
        "validation": 50,
        "test": 200,
    }
    for user in users:
        own = df["subject_pseudonym"] == user
        counts = {
            split: int((own & (df["split"] == split)).sum()) for split in expected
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

# --------------------------------------------------------------------------- #
# Execution
# --------------------------------------------------------------------------- #
def _output_path(config: Mapping[str, Any], key: str) -> Path:
    return _resolve(config["output"][key])


def _write_csv(frame: pd.DataFrame, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(path, index=False, float_format="%.10g")
    return path


def _template_snapshot(representation: Representation) -> dict[str, Any]:
    templates = np.vstack([representation.templates[user] for user in representation.users])
    ones = templates.sum(axis=1)
    return {
        "n_templates": int(templates.shape[0]),
        "n_bits": int(templates.shape[1]),
        "unique_templates": int(np.unique(templates, axis=0).shape[0]),
        "template_ones_min": int(ones.min()),
        "template_ones_max": int(ones.max()),
        "all_templates_all_ones": bool(np.all(templates == 1)),
        "all_templates_constant": bool(
            np.all(templates == templates[:, [0]])
        ),
    }


def run_experiment(config_path: str | Path) -> dict[str, Any]:
    started = datetime.now(timezone.utc)
    wall_start = time.perf_counter()
    config, base_config, config_hash = load_e3_config(config_path)
    run_id = f"{EXPERIMENT_ID}_{started.strftime('%Y%m%dT%H%M%SZ')}_{secrets.token_hex(3)}"
    log_path = setup_logging(config["output"]["log_file"])

    LOGGER.info("=" * 78)
    LOGGER.info("QPriv-ZTA Experiment E3 (entropy estimation)")
    LOGGER.info("Run id      : %s", run_id)
    LOGGER.info("Config      : %s", config_path)
    LOGGER.info("Config hash : %s", config_hash)
    LOGGER.info("Log         : %s", log_path)
    LOGGER.info("=" * 78)

    environment = environment_with_e3_packages()
    frozen_before = snapshot_frozen_outputs()
    dataset_path = _resolve(config["dataset"]["path"])
    dataset_sha_before = file_sha256(dataset_path)
    LOGGER.info(
        "Snapshot: %d frozen E1/E2 files; dataset SHA-256=%s",
        len(frozen_before),
        dataset_sha_before,
    )

    df, features, users, dataset_report, split_summary = prepare_dataset(config)
    representation = build_representation(df, features, config)
    template_info = _template_snapshot(representation)
    LOGGER.info(
        "Representation: %d users, %d bits, %d unique templates, all-ones=%s",
        len(users),
        len(features),
        template_info["unique_templates"],
        template_info["all_templates_all_ones"],
    )
    if template_info["unique_templates"] != 1:
        LOGGER.warning(
            "Templates are not all identical; template joint entropy is not "
            "forced to zero by construction."
        )

    confidence = float(config["entropy"]["confidence_level"])
    resamples = int(config["entropy"]["bootstrap_resamples"])
    joint_resamples = int(config["entropy"]["joint_bootstrap_resamples"])
    seed = int(config["entropy"]["bootstrap_seed"])
    guessing_cfg = config["guess"]
    smoothing = float(guessing_cfg["smoothing"])

    LOGGER.info("Stage 1/7: per-bit marginal entropy")
    distributions = bit_distribution_frame(representation, confidence=confidence)
    per_bit = per_bit_entropy_frame(
        distributions,
        representation,
        confidence=confidence,
        n_resamples=resamples,
        seed=seed,
    )

    LOGGER.info("Stage 2/7: per-user and joint-word entropy")
    user_entropy = user_entropy_frame(representation, confidence=confidence)
    joint_entropy = joint_entropy_frame(
        representation,
        user_entropy,
        n_resamples=joint_resamples,
        confidence=confidence,
        seed=seed,
    )

    LOGGER.info("Stage 3/7: conditional entropy and temporal predictability")
    conditional = conditional_entropy_frame(
        representation,
        confidence=confidence,
        n_resamples=resamples,
        seed=seed,
        smoothing=smoothing,
    )

    LOGGER.info("Stage 4/7: correlation and dependence diagnostics")
    bit_correlation, feature_correlation, correlation_summary = correlation_outputs(
        representation,
        method=str(config["evaluation"]["feature_correlation_method"]),
    )

    LOGGER.info("Stage 5/7: session stability")
    session_stability = session_stability_frame(representation)
    session_summary = session_summary_frame(
        session_stability,
        confidence=confidence,
        n_resamples=resamples,
        seed=seed,
    )

    LOGGER.info("Stage 6/7: auxiliary-data guessing experiment")
    raw_guessing, guessing_summary, leakage = run_guessing_experiment(
        representation, config
    )

    LOGGER.info("Stage 7/7: aggregate metrics and exports")
    aggregate = aggregate_metrics_frame(
        representation,
        user_entropy,
        joint_entropy,
        conditional,
        correlation_summary,
        session_stability,
        guessing_summary,
        confidence=confidence,
        n_resamples=resamples,
        seed=seed,
    )

    # Export tables.
    output_paths: dict[str, Path] = {
        "raw_bit_distributions": _output_path(config, "raw_bit_distributions"),
        "raw_guessing_scores": _output_path(config, "raw_guessing_scores"),
        "bit_correlation_matrix": _output_path(config, "bit_correlation_matrix"),
        "feature_correlation_matrix": _output_path(config, "feature_correlation_matrix"),
        "per_bit_entropy": _output_path(config, "per_bit_entropy"),
        "user_entropy": _output_path(config, "user_entropy"),
        "joint_entropy": _output_path(config, "joint_entropy"),
        "conditional_entropy": _output_path(config, "conditional_entropy"),
        "guessing_summary": _output_path(config, "guessing_summary"),
        "aggregate_metrics": _output_path(config, "aggregate_metrics"),
        "session_stability": _output_path(config, "session_stability"),
        "session_summary": _output_path(config, "session_summary"),
    }
    frames = {
        "raw_bit_distributions": distributions,
        "raw_guessing_scores": raw_guessing,
        "bit_correlation_matrix": bit_correlation,
        "feature_correlation_matrix": feature_correlation,
        "per_bit_entropy": per_bit,
        "user_entropy": user_entropy,
        "joint_entropy": joint_entropy,
        "conditional_entropy": conditional,
        "guessing_summary": guessing_summary,
        "aggregate_metrics": aggregate,
        "session_stability": session_stability,
        "session_summary": session_summary,
    }
    for key, path in output_paths.items():
        _write_csv(frames[key], path)
        LOGGER.info("Wrote %-28s rows=%-7d %s", key, len(frames[key]), path)

    figures_dir = _resolve(config["output"]["figures_dir"])
    figure_paths: dict[str, Path] = {}
    figure_paths["per_bit_entropy"] = e3_plots.plot_per_bit_entropy(
        per_bit, figures_dir / "E3_per_bit_entropy.png"
    )
    figure_paths["joint_entropy_distribution"] = e3_plots.plot_joint_entropy_distribution(
        user_entropy, joint_entropy, figures_dir / "E3_joint_entropy_distribution.png"
    )
    figure_paths["bit_correlation"] = e3_plots.plot_bit_correlation(
        bit_correlation, figures_dir / "E3_bit_correlation.png"
    )
    figure_paths["session_stability"] = e3_plots.plot_session_stability(
        session_summary, figures_dir / "E3_session_stability.png"
    )
    figure_paths["guessing_success"] = e3_plots.plot_guessing_success(
        guessing_summary, figures_dir / "E3_guessing_success.png"
    )
    figure_paths["side_information"] = e3_plots.plot_side_information(
        guessing_summary, figures_dir / "E3_side_information.png"
    )
    for key, path in figure_paths.items():
        LOGGER.info("Wrote figure %-28s %s", key, path)

    # Frozen-artifact and dataset integrity.
    frozen_integrity = verify_frozen_outputs(frozen_before)
    dataset_sha_after = file_sha256(dataset_path)
    dataset_unchanged = dataset_sha_before == dataset_sha_after
    LOGGER.info(
        "Frozen E1/E2 outputs unchanged=%s; dataset unchanged=%s",
        frozen_integrity["unchanged"],
        dataset_unchanged,
    )
    if not frozen_integrity["unchanged"] or not dataset_unchanged:
        raise RuntimeError(
            "Integrity failure: E3 modified a frozen E1/E2 artifact or the dataset"
        )

    LOGGER.info("Executing the test suite")
    tests = run_test_suite(config)
    if tests.get("executed"):
        LOGGER.info(
            "Tests: passed=%d failed=%d errors=%d skipped=%d (%.1f s) log=%s",
            tests["passed"],
            tests["failed"],
            tests["errors"],
            tests["skipped"],
            tests["wall_time_s"],
            tests["log"],
        )
        if tests["returncode"] != 0 or tests["failed"] or tests["errors"]:
            raise RuntimeError(f"Test suite failed: {tests['summary_line']}")

    # Output hashes (report/summary hashed below after writing).
    output_hashes = {
        str(path.relative_to(PROJECT_ROOT)).replace("\\", "/"): hash_file(path)
        for path in list(output_paths.values()) + list(figure_paths.values())
        if path.exists()
    }

    metrics: dict[str, Any] = {}
    for _, row in aggregate.iterrows():
        key = str(row["metric"])
        if key in metrics:
            continue
        metrics[key] = {
            "value": None if pd.isna(row["value"]) else float(row["value"]),
            "ci_low": None if pd.isna(row["ci_low"]) else float(row["ci_low"]),
            "ci_high": None if pd.isna(row["ci_high"]) else float(row["ci_high"]),
            "population": str(row["population"]),
            "note": str(row["note"]),
        }

    split_attempts = {
        split: int(sum(representation.bits[user][split].shape[0] for user in users))
        for split in ("enrolment", "validation", "test")
    }
    summary: dict[str, Any] = {
        "experiment": EXPERIMENT_ID,
        "run_id": run_id,
        "status": "completed",
        "timestamp_utc": started.isoformat(),
        "wall_time_s": float(time.perf_counter() - wall_start),
        "config_path": str(config_path).replace("\\", "/"),
        "config_hash_sha256": config_hash,
        "base_config": config["project"]["base_config"],
        "git_commit": environment.get("git_commit", "unavailable"),
        "environment": environment,
        "dataset": {
            "path": str(config["dataset"]["path"]),
            "md5": file_md5(dataset_path),
            "sha256": dataset_sha_after,
            "report": dataset_report,
            "split": split_summary,
            "attempts_per_split": split_attempts,
            "users": len(users),
            "features": len(features),
        },
        "quantizer": {
            **template_info,
            "primary": str(config["quantizer"]["primary"]),
            "bit_rule": str(config["quantizer"]["bit_rule"]),
            "majority_tie": int(config["quantizer"]["majority_tie"]),
        },
        "bootstrap": {
            "method": "percentile bootstrap over users (not attempts)",
            "resamples": resamples,
            "joint_resamples": joint_resamples,
            "confidence": confidence,
            "seed": seed,
        },
        "guessing": {
            "budgets": [int(value) for value in guessing_cfg["budgets"]],
            "max_budget": int(guessing_cfg["max_budget"]),
            "scenarios": list(guessing_cfg["scenarios"])
            + (["R_random"] if guessing_cfg.get("random_baseline") else []),
            "smoothing": smoothing,
            "schema_shrinkage": float(guessing_cfg["schema_shrinkage"]),
            "targets": list(guessing_cfg["targets"]),
            "leakage_check": leakage,
            "raw_rows": int(len(raw_guessing)),
            "summary_rows": int(len(guessing_summary)),
        },
        "tests": tests,
        "integrity": {
            "frozen_outputs": frozen_integrity,
            "dataset_sha256_before": dataset_sha_before,
            "dataset_sha256_after": dataset_sha_after,
            "dataset_unchanged": dataset_unchanged,
            "raw_traces_exported": False,
            "bit_strings_exported": False,
        },
        "outputs": {
            "tables": {
                key: str(path.relative_to(PROJECT_ROOT)).replace("\\", "/")
                for key, path in output_paths.items()
            },
            "figures": {
                key: str(path.relative_to(PROJECT_ROOT)).replace("\\", "/")
                for key, path in figure_paths.items()
            },
            "sha256": output_hashes,
        },
        "row_counts": {key: int(len(frame)) for key, frame in frames.items()},
        "metrics": metrics,
        "notes": [
            "Marginal min-entropies are reported per bit and never summed into a joint value.",
            "Plug-in joint entropy is sample-limited and is not a lower bound on source entropy.",
            "The 31-bit representation cannot contain more than 31 bits of entropy.",
            "All 51 enrolled templates are identical under the frozen E1 quantizer.",
            "Attacker models use auxiliary users' enrolment data only; target test attempts are excluded.",
            "Side-information scenarios S1-S3 are documented sensitivities, not baseline assumptions.",
        ],
    }

    summary_path = _output_path(config, "summary_json")
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with open(summary_path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True, default=str)
    LOGGER.info("Wrote summary %s", summary_path)

    report_path = _output_path(config, "report")
    write_report(
        report_path,
        config=config,
        summary=summary,
        frames=frames,
        correlation_summary=correlation_summary,
    )
    LOGGER.info("Wrote report %s", report_path)

    # Headline log.
    def value(name: str) -> Any:
        return metrics.get(name, {}).get("value")

    LOGGER.info("-" * 78)
    LOGGER.info("HEADLINE")
    LOGGER.info(
        "Marginal min-entropy per bit (test user mean): %.4f bits; descriptive "
        "sum %.4f bits (NOT joint)",
        value("mean_marginal_min_entropy_bits_test"),
        value("sum_marginal_min_entropy_bits_test_descriptive"),
    )
    LOGGER.info(
        "Per-user joint plug-in Shannon (test): %.4f bits; pooled plug-in %.4f bits; "
        "templates distinct=%s (median estimate %.4f bits)",
        value("joint_plugin_shannon_bits_test_user_mean"),
        value("pooled_plugin_shannon_bits_test"),
        value("template_distinct_words"),
        value("template_plugin_shannon_bits"),
    )
    for scenario in ("S0_aux_only", "S1_public_quantizer", "S2_task_metadata", "S3_target_template", "R_random"):
        rate = value(f"guess_{scenario}_attempt_success_rate_at_1000")
        if rate is not None:
            LOGGER.info("Attempt guessing success@1000 %-22s %.4f", scenario, rate)
    LOGGER.info(
        "Template guessing success@1 S0=%.4f; E1/E2 unchanged=%s",
        value("guess_S0_aux_only_template_success_rate_at_10") or 0.0,
        frozen_integrity["unchanged"],
    )
    LOGGER.info("Total wall time: %.2f s", summary["wall_time_s"])
    LOGGER.info("=" * 78)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run QPriv-ZTA Experiment E3")
    parser.add_argument(
        "--config",
        default=str(PROJECT_ROOT / "configs" / "config_e3.yaml"),
        help="Path to the frozen E3 YAML configuration",
    )
    args = parser.parse_args()
    run_experiment(args.config)


if __name__ == "__main__":
    main()
