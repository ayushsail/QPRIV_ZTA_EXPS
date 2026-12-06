"""Execute QPriv-ZTA Experiment E4 (helper-data leakage).

Run from the project root::

    python -m src.experiments.run_e4

The run reuses the frozen E1 dataset, split and 31-bit quantizer, the frozen
E2 BCH configuration and the E3 entropy/guessing methodology.  It evaluates
documented attacker views A-E, measures helper-data and commitment exposure,
tests same-user linkability across independent enrolments, compares one versus
two helper records, and compares the result with E3.

Integrity rules enforced by this module
---------------------------------------
* E1/E2/E3 outputs and the dataset are hashed before and after; the run aborts
  if any frozen artifact changes.
* Attacker models are fitted on auxiliary users' enrolment data only.  A target
  user's test attempts are used for scoring, never for fitting.
* No raw timing trace, bit-string template, BCH codeword, device secret,
  commitment value or reconstructed secret is written to any result file.
* The full pytest suite is executed inside the run and the real counts are
  recorded.  A failing suite aborts the run.
* Missing dependencies are reported, not silently replaced:
  - ``13ExperimentsGuide.md`` does not exist in the repository.
  - The repository has no commitment implementation; E4 uses a clearly
    labelled reference SHA-256 commitment.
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
from ..entropy.pipeline import build_representation
from ..fuzzy.bch_encoder import BCHCode, BCHConfig
from ..run_e1 import environment_report
from ..security.commitment import commitment_metadata
from ..split_dataset import (
    attach_split,
    build_split_manifest,
    session_to_split,
    validate_split_manifest,
)
from . import e4_plots
from .e4_attacks import (
    ATTACKER_SCENARIOS,
    DEFAULT_BUDGETS,
    E3_COMPARABLE_BUDGETS,
    add_pair_features,
    aggregate_entropy_rows,
    aggregate_scenario_rows,
    attacker_view_frame,
    build_record_pairs,
    build_representation_for_spec,
    evaluate_user_scenarios,
    fit_baseline_models,
    generate_enrolments,
    helper_record_comparison,
    linkability_metrics,
    scenario_headline_table,
    template_snapshot,
)
from .e4_report import write_report

PROJECT_ROOT = Path(__file__).resolve().parents[2]
LOGGER = logging.getLogger("qpriv.e4")
EXPERIMENT_ID = "E4"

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
    "results/E3_*",
    "results/processed/E3_*",
    "results/raw/E3_*",
    "figures/E3_*",
    "logs/E3_*",
    "configs/subject_pseudonym_map.csv",
)

REQUIRED_CSV_OUTPUTS = (
    "raw_attacker_views",
    "raw_guessing_scores",
    "raw_linkability_scores",
    "raw_helper_record_comparison",
    "scenario_comparison",
    "user_leakage_metrics",
    "linkability_metrics",
    "entropy_comparison",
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


def load_e4_config(path: str | Path) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Merge the E4 overrides over the frozen E1 config."""
    config_path = Path(path)
    raw_text = config_path.read_text(encoding="utf-8")
    overrides = yaml.safe_load(raw_text)
    if not isinstance(overrides, dict):
        raise ValueError("config_e4.yaml did not produce a mapping")
    base_rel = overrides.get("project", {}).get("base_config")
    if not base_rel:
        raise ValueError("config_e4.yaml must set project.base_config")
    base_path = _resolve(base_rel)
    with open(base_path, "r", encoding="utf-8") as handle:
        base = yaml.safe_load(handle)
    if not isinstance(base, dict):
        raise ValueError("base config did not produce a mapping")
    config = deep_merge(base, overrides)
    config["output"] = dict(overrides["output"])
    config["project"]["experiment_id"] = EXPERIMENT_ID
    config["project"]["base_config"] = str(base_path.relative_to(PROJECT_ROOT))
    validate_e4_config(config)
    config_hash = hashlib.sha256(
        (raw_text + "\n" + json.dumps(base, sort_keys=True, default=str)).encode("utf-8")
    ).hexdigest()
    return config, base, config_hash


def validate_e4_config(config: Mapping[str, Any]) -> None:
    dataset = config["dataset"]
    split = config["split"]
    quantizer = config["quantizer"]
    bch = config["bch"]
    helper = config["helper"]
    attacker = config["attacker"]

    if int(dataset["n_features"]) != 31:
        raise ValueError("E4 is fixed to the 31 CMU timing features")
    if int(config["quantization"]["n_bits"]) != 31:
        raise ValueError("E4 is fixed to the 31-bit E1 representation")
    if list(split["enrolment_sessions"]) != [1, 2, 3]:
        raise ValueError("Frozen enrolment sessions must be 1-3")
    if list(split["validation_sessions"]) != [4]:
        raise ValueError("Frozen validation session must be 4")
    if list(split["test_sessions"]) != [5, 6, 7, 8]:
        raise ValueError("Frozen test sessions must be 5-8")

    if str(quantizer["primary"]) != "median_ge_tie1":
        raise ValueError("E4 must reuse the frozen E1 quantizer")
    if str(quantizer["bit_rule"]) != "ge" or int(quantizer["majority_tie"]) != 1:
        raise ValueError("E4 quantizer must be 'ge' with tie->1")

    if str(bch["name"]) != "BCH_31_1_t15":
        raise ValueError("E4 must reuse the frozen E2 selection BCH_31_1_t15")
    if int(bch["n"]) != 31 or int(bch["k"]) != 1:
        raise ValueError("E4 BCH parameters must be n=31, k=1")
    if bool(bch["defensible"]):
        raise ValueError(
            "E2 marked BCH_31_1_t15 not defensible; E4 must not relabel it"
        )

    if int(helper["n_records"]) != 2:
        raise ValueError("E4 requires exactly two independent enrolments per user")
    if str(helper["primary_condition"]) != "independent":
        raise ValueError("E4 primary condition must be independent")
    if int(helper["secret_bytes"]) < 16:
        raise ValueError("E4 device secret must be at least 16 bytes")
    if int(helper["max_coset_bits"]) < int(bch["k"]):
        raise ValueError("helper.max_coset_bits must cover the code dimension")

    budgets = [int(value) for value in attacker["budgets"]]
    if budgets != sorted(set(budgets)) or min(budgets) < 1:
        raise ValueError("attacker.budgets must be distinct positive ascending values")
    if int(attacker["max_budget"]) != max(budgets):
        raise ValueError("attacker.max_budget must equal the largest budget")
    known = {"A", "B", "C", "D", "D_compromised", "E"}
    if set(attacker["scenarios"]) != known:
        raise ValueError(f"E4 attacker scenarios must be exactly {sorted(known)}")
    if int(attacker["target_test_attempts_used_in_fit"]) != 0:
        raise ValueError("Target test attempts must not be used for fitting")

    for key, value in config["output"].items():
        path = str(value).replace("\\", "/")
        if key == "figures_dir":
            if path.rstrip("/") != "figures":
                raise ValueError("E4 figures_dir must be 'figures'")
        elif key == "logs_dir":
            if path.rstrip("/") != "logs":
                raise ValueError("E4 logs_dir must be 'logs'")
        elif key == "log_file":
            if not path.startswith("logs/E4"):
                raise ValueError("E4 log_file must be under logs/E4")
        elif key == "report":
            if path != "results/E4_report.md":
                raise ValueError("E4 report must be results/E4_report.md")
        elif key == "summary_json":
            if path != "results/E4_summary.json":
                raise ValueError("E4 summary must be results/E4_summary.json")
        elif not (
            path.startswith("results/raw/E4")
            or path.startswith("results/processed/E4")
        ):
            raise ValueError(f"Unexpected E4 output path for {key}: {value}")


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
        "galois",
    ):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = "not installed"
    return versions


def environment_with_e4_packages() -> dict[str, Any]:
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
    test_log = _resolve(evaluation.get("test_log", "logs/E4_tests.log"))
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
def prepare_dataset(
    config: Mapping[str, Any],
) -> tuple[pd.DataFrame, list[str], list[str], dict, dict]:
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
            "E1 subject pseudonym map not found; E4 uses the deterministic "
            "mapping in memory only (no map file is written)."
        )

    manifest = build_split_manifest(df, config)
    split_summary = validate_split_manifest(manifest, config)
    df = attach_split(df, manifest)
    users = sorted(df["subject_pseudonym"].unique())
    if len(users) != int(config["dataset"]["n_subjects"]):
        raise RuntimeError("Pseudonymized user count does not match the dataset")

    expected = {"enrolment": 150, "validation": 50, "test": 200}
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
# Export helpers
# --------------------------------------------------------------------------- #
def _output_path(config: Mapping[str, Any], key: str) -> Path:
    return _resolve(config["output"][key])


def _write_csv(frame: pd.DataFrame, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(path, index=False, float_format="%.10g")
    return path


def _parameter_set(config: Mapping[str, Any]) -> str:
    return (
        f"{config['bch']['name']}|{config['quantizer']['primary']}|"
        f"{config['helper']['commitment_construction']}"
    )


def _add_metadata(
    frame: pd.DataFrame,
    *,
    run_id: str,
    timestamp: str,
    seed: int,
    split: str,
    parameter_set: str,
    scenario: str | None = None,
    n_records: int | None = None,
) -> pd.DataFrame:
    """Add the required per-row metadata without touching measured columns."""
    out = frame.copy()
    if "experiment_id" not in out.columns:
        out.insert(0, "experiment_id", EXPERIMENT_ID)
    if "run_id" not in out.columns:
        out.insert(1, "run_id", run_id)
    if "timestamp" not in out.columns:
        out.insert(2, "timestamp", timestamp)
    if "user_id_pseudonym" not in out.columns:
        if "user_a" in out.columns:
            out["user_id_pseudonym"] = out["user_a"]
        else:
            out["user_id_pseudonym"] = "ALL"
    if "scenario" not in out.columns and scenario is not None:
        out["scenario"] = scenario
    if "n_records" not in out.columns and n_records is not None:
        out["n_records"] = int(n_records)
    if "parameter_set" not in out.columns:
        out["parameter_set"] = parameter_set
    if "seed" not in out.columns:
        out["seed"] = int(seed)
    if "split" not in out.columns:
        out["split"] = split
    if "outcome" not in out.columns:
        out["outcome"] = "measured"
    return out


# --------------------------------------------------------------------------- #
# Entropy comparison with E3
# --------------------------------------------------------------------------- #
def build_entropy_comparison(
    entropy_aggregate: pd.DataFrame,
    *,
    config: Mapping[str, Any],
    run_id: str,
    timestamp: str,
    seed: int,
    parameter_set: str,
) -> pd.DataFrame:
    """Join E4's measured entropy quantities to the E3 reported reference.

    Every row states whether the two quantities are directly comparable.  The
    E3 reference is loaded from ``results/E3_summary.json`` and is never
    recomputed or altered.
    """
    e3_path = _resolve(config["entropy"]["e3_summary"])
    if not e3_path.exists():
        raise FileNotFoundError(
            f"E3 summary not found at {e3_path}; E4 requires the E3 reference"
        )
    with open(e3_path, "r", encoding="utf-8") as handle:
        e3 = json.load(handle)
    e3_metrics = e3.get("metrics", {})

    def e3_value(name: str) -> float | None:
        entry = e3_metrics.get(name)
        if not entry:
            return None
        value = entry.get("value")
        return float(value) if value is not None else None

    def e4_value(metric: str) -> tuple[float | None, float | None, float | None]:
        rows = entropy_aggregate[entropy_aggregate["metric"] == metric]
        if rows.empty:
            return None, None, None
        row = rows.iloc[0]
        return (
            None if pd.isna(row["value"]) else float(row["value"]),
            None if pd.isna(row["ci_low"]) else float(row["ci_low"]),
            None if pd.isna(row["ci_high"]) else float(row["ci_high"]),
        )

    comparisons = [
        (
            "marginal_min_entropy_mean_bits",
            "mean_marginal_min_entropy_bits_test",
            "Directly comparable: mean per-bit marginal min-entropy on test.",
        ),
        (
            "marginal_min_entropy_descriptive_sum_bits",
            "sum_marginal_min_entropy_bits_test_descriptive",
            "Directly comparable: descriptive sum, NOT a joint min-entropy.",
        ),
        (
            "joint_plugin_shannon_bits",
            "joint_plugin_shannon_bits_test_user_mean",
            "Directly comparable: per-user plug-in joint Shannon on test.",
        ),
        (
            "helper_exposed_cross_entropy_bits",
            "conditional_exposed_template_marginal_joint_word_cross_entropy_bits",
            "Reference only: E3 exposed-template marginal vs E4 helper-conditional "
            "model; both are attacker cross-entropy upper bounds, not entropies.",
        ),
        (
            "commitment_compromised_cross_entropy_bits",
            "conditional_exposed_template_marginal_joint_word_cross_entropy_bits",
            "Reference only: device-secret compromise gives the same exposed-"
            "template attacker view as E3 S3.",
        ),
    ]
    rows: list[dict[str, Any]] = []
    for e4_metric, e3_metric, note in comparisons:
        value, low, high = e4_value(e4_metric)
        reference = e3_value(e3_metric)
        rows.append(
            {
                "experiment_id": EXPERIMENT_ID,
                "run_id": run_id,
                "timestamp": timestamp,
                "user_id_pseudonym": "ALL",
                "scenario": "E3_comparison",
                "n_records": int(config["helper"]["n_records"]),
                "parameter_set": parameter_set,
                "seed": int(seed),
                "split": "test",
                "outcome": "measured",
                "e4_metric": e4_metric,
                "e4_value": value,
                "e4_ci_low": low,
                "e4_ci_high": high,
                "e3_metric": e3_metric,
                "e3_value": reference,
                "difference_e4_minus_e3": (
                    None
                    if value is None or reference is None
                    else float(value - reference)
                ),
                "source": "E4_recomputed_vs_E3_reported",
                "note": note,
            }
        )
    return pd.DataFrame(rows)


# --------------------------------------------------------------------------- #
# Execution
# --------------------------------------------------------------------------- #
def run_experiment(config_path: str | Path) -> dict[str, Any]:
    started = datetime.now(timezone.utc)
    wall_start = time.perf_counter()
    config, base_config, config_hash = load_e4_config(config_path)
    run_id = f"{EXPERIMENT_ID}_{started.strftime('%Y%m%dT%H%M%SZ')}_{secrets.token_hex(3)}"
    timestamp = started.isoformat()
    log_path = setup_logging(config["output"]["log_file"])

    LOGGER.info("=" * 78)
    LOGGER.info("QPriv-ZTA Experiment E4 (helper-data leakage)")
    LOGGER.info("Run id      : %s", run_id)
    LOGGER.info("Config      : %s", config_path)
    LOGGER.info("Config hash : %s", config_hash)
    LOGGER.info("Log         : %s", log_path)
    LOGGER.info("=" * 78)
    LOGGER.info("Dependency audit: 13ExperimentsGuide.md present=%s", _guide_present())
    LOGGER.info(
        "Dependency audit: commitment implementation present=%s; using %s",
        _commitment_implementation_present(),
        config["helper"]["commitment_construction"],
    )

    environment = environment_with_e4_packages()
    frozen_before = snapshot_frozen_outputs()
    dataset_path = _resolve(config["dataset"]["path"])
    dataset_sha_before = file_sha256(dataset_path)
    LOGGER.info(
        "Snapshot: %d frozen E1/E2/E3 files; dataset SHA-256=%s",
        len(frozen_before),
        dataset_sha_before,
    )

    df, features, users, dataset_report, split_summary = prepare_dataset(config)
    representation = build_representation(df, features, config)
    template_info = template_snapshot(representation)
    LOGGER.info(
        "Representation: %d users, %d bits, %d unique templates, all-ones=%s",
        len(users),
        len(features),
        template_info["unique_templates"],
        template_info["all_templates_all_ones"],
    )
    if template_info["unique_templates"] == 1:
        LOGGER.warning(
            "All enrolled templates are identical.  Template recovery and "
            "linkability cannot separate users under this quantizer; E4 "
            "reports the ceiling rather than hiding it."
        )

    bch_cfg = config["bch"]
    code = BCHCode(BCHConfig(name=str(bch_cfg["name"]), k=int(bch_cfg["k"]), n=int(bch_cfg["n"])))
    LOGGER.info(
        "BCH: %s [n=%d,k=%d,d=%d,t=%d] defensible=%s",
        code.config.name,
        code.n,
        code.k,
        code.d,
        code.t,
        bch_cfg["defensible"],
    )

    seed = int(config["project"]["seed"])
    attacker_cfg = config["attacker"]
    budgets = tuple(int(value) for value in attacker_cfg["budgets"])
    max_budget = int(attacker_cfg["max_budget"])
    smoothing = float(attacker_cfg["smoothing"])
    n_records = int(config["helper"]["n_records"])
    max_coset_bits = int(config["helper"]["max_coset_bits"])
    parameter_set = _parameter_set(config)

    LOGGER.info("Stage 1/7: independent enrolments and helper records")
    records, enrolment_metadata = generate_enrolments(
        representation,
        code,
        seed=seed,
        n_records=n_records,
        condition=str(config["helper"]["primary_condition"]),
        secret_bytes=int(config["helper"]["secret_bytes"]),
    )
    distinct_records, distinct_metadata = generate_enrolments(
        representation,
        code,
        seed=seed + 1,
        n_records=n_records,
        condition=str(config["helper"]["sensitivity_condition"]),
        secret_bytes=int(config["helper"]["secret_bytes"]),
    )
    LOGGER.info(
        "Generated %d primary records (collisions=%d) and %d distinct-condition "
        "records (collisions=%d)",
        enrolment_metadata["total_records"],
        enrolment_metadata["codeword_collisions_within_user"],
        distinct_metadata["total_records"],
        distinct_metadata["codeword_collisions_within_user"],
    )

    LOGGER.info("Stage 2/7: attacker scenarios A-E per user")
    scenario_rows: list[dict[str, Any]] = []
    entropy_rows: list[dict[str, Any]] = []
    raw_guessing_rows: list[dict[str, Any]] = []
    helper_rows: list[dict[str, Any]] = []
    for index, user in enumerate(users, start=1):
        user_scenario_rows, entropy_row, user_raw_rows = evaluate_user_scenarios(
            representation=representation,
            user=user,
            code=code,
            record0=records[(user, 0)],
            record1=records.get((user, 1)),
            budgets=budgets,
            max_budget=max_budget,
            smoothing=smoothing,
            max_coset_bits=max_coset_bits,
            run_id=run_id,
            timestamp=timestamp,
            n_records=n_records,
            quantizer_name=str(config["quantizer"]["primary"]),
        )
        scenario_rows.extend(user_scenario_rows)
        entropy_rows.append(entropy_row)
        raw_guessing_rows.extend(user_raw_rows)

        template_model, _attempt_model, _meta = fit_baseline_models(
            representation, user, smoothing=smoothing
        )
        helper_rows.extend(
            helper_record_comparison(
                representation=representation,
                user=user,
                code=code,
                record0=records[(user, 0)],
                record1=records.get((user, 1)),
                template_model=template_model,
                budgets=budgets,
                max_coset_bits=max_coset_bits,
            )
        )
        if index % 10 == 0 or index == len(users):
            LOGGER.info("  evaluated %d/%d users", index, len(users))

    scenario_frame = pd.DataFrame(scenario_rows)
    entropy_frame = pd.DataFrame(entropy_rows)
    raw_guessing = pd.DataFrame(raw_guessing_rows)
    helper_frame = pd.DataFrame(helper_rows)

    LOGGER.info("Stage 3/7: scenario aggregation")
    scenario_aggregate = aggregate_scenario_rows(
        scenario_frame,
        n_resamples=int(config["evaluation"]["bootstrap_resamples"]),
        confidence=float(config["evaluation"]["confidence_level"]),
        seed=int(config["linkability"]["seed"]),
    )
    scenario_headline = scenario_headline_table(scenario_aggregate)

    LOGGER.info("Stage 4/7: linkability across independent enrolments")
    pair_frame = build_record_pairs(records, users, n_records=n_records)
    pair_features = add_pair_features(pair_frame, records, code)
    link_aggregate, link_per_user = linkability_metrics(
        pair_features,
        seed=int(config["linkability"]["seed"]),
        n_resamples=int(config["linkability"]["bootstrap_resamples"]),
        confidence=float(config["linkability"]["confidence_level"]),
    )

    # Sensitivity: distinct-codeword condition.  This does not replace the
    # primary result; it shows whether the linkability conclusion depends on
    # the 50% codeword collision rate of the k=1 code.
    distinct_pairs = add_pair_features(
        build_record_pairs(distinct_records, users, n_records=n_records),
        distinct_records,
        code,
    )
    distinct_link_aggregate, _distinct_per_user = linkability_metrics(
        distinct_pairs,
        seed=int(config["linkability"]["seed"]) + 1,
        n_resamples=int(config["linkability"]["bootstrap_resamples"]),
        confidence=float(config["linkability"]["confidence_level"]),
    )
    distinct_link_aggregate.insert(0, "condition", "distinct")
    link_aggregate.insert(0, "condition", "independent")
    link_aggregate = pd.concat([link_aggregate, distinct_link_aggregate], ignore_index=True)

    LOGGER.info("Stage 5/7: entropy comparison with E3")
    entropy_aggregate = aggregate_entropy_rows(
        entropy_frame,
        n_resamples=int(config["entropy"]["bootstrap_resamples"]),
        confidence=float(config["entropy"]["confidence_level"]),
        seed=int(config["entropy"]["bootstrap_seed"]),
    )
    entropy_comparison = build_entropy_comparison(
        entropy_aggregate,
        config=config,
        run_id=run_id,
        timestamp=timestamp,
        seed=seed,
        parameter_set=parameter_set,
    )

    LOGGER.info("Stage 6/7: export tables")
    views = attacker_view_frame()
    views["n_records"] = views["scenario"].map(
        {"A": 0, "B": 0, "C": 1, "D": 1, "D_compromised": 1, "E": n_records}
    )
    views = _add_metadata(
        views,
        run_id=run_id,
        timestamp=timestamp,
        seed=seed,
        split="documentation",
        parameter_set=parameter_set,
    )
    views["outcome"] = "documented"

    raw_guessing = _add_metadata(
        raw_guessing,
        run_id=run_id,
        timestamp=timestamp,
        seed=seed,
        split="test",
        parameter_set=parameter_set,
        n_records=n_records,
    )
    pair_features = _add_metadata(
        pair_features,
        run_id=run_id,
        timestamp=timestamp,
        seed=seed,
        split="enrolment",
        parameter_set=parameter_set,
        scenario="E",
        n_records=n_records,
    )
    helper_frame = _add_metadata(
        helper_frame,
        run_id=run_id,
        timestamp=timestamp,
        seed=seed,
        split="enrolment",
        parameter_set=parameter_set,
        scenario="E",
        n_records=n_records,
    )
    scenario_aggregate = _add_metadata(
        scenario_aggregate,
        run_id=run_id,
        timestamp=timestamp,
        seed=seed,
        split="test",
        parameter_set=parameter_set,
    )
    scenario_aggregate["outcome"] = "measured"
    entropy_frame = _add_metadata(
        entropy_frame,
        run_id=run_id,
        timestamp=timestamp,
        seed=seed,
        split="test",
        parameter_set=parameter_set,
        scenario="A-D_compromised",
        n_records=n_records,
    )
    link_aggregate = _add_metadata(
        link_aggregate,
        run_id=run_id,
        timestamp=timestamp,
        seed=seed,
        split="enrolment",
        parameter_set=parameter_set,
        scenario="E",
        n_records=n_records,
    )
    link_per_user = _add_metadata(
        link_per_user,
        run_id=run_id,
        timestamp=timestamp,
        seed=seed,
        split="enrolment",
        parameter_set=parameter_set,
        scenario="E",
        n_records=n_records,
    )

    output_paths: dict[str, Path] = {
        key: _output_path(config, key) for key in REQUIRED_CSV_OUTPUTS
    }
    frames = {
        "raw_attacker_views": views,
        "raw_guessing_scores": raw_guessing,
        "raw_linkability_scores": pair_features,
        "raw_helper_record_comparison": helper_frame,
        "scenario_comparison": scenario_aggregate,
        "user_leakage_metrics": entropy_frame,
        "linkability_metrics": pd.concat(
            [
                link_aggregate.assign(population_scope="aggregate"),
                link_per_user.assign(population_scope="per_user"),
            ],
            ignore_index=True,
            sort=False,
        ),
        "entropy_comparison": entropy_comparison,
    }
    for key, path in output_paths.items():
        _write_csv(frames[key], path)
        LOGGER.info("Wrote %-30s rows=%-7d %s", key, len(frames[key]), path)

    LOGGER.info("Stage 7/7: figures")
    figures_dir = _resolve(config["output"]["figures_dir"])
    figure_paths: dict[str, Path] = {}
    figure_paths["attacker_view_comparison"] = e4_plots.plot_attacker_view_comparison(
        scenario_headline, figures_dir / "E4_attacker_view_comparison.png"
    )
    figure_paths["guessing_success_comparison"] = e4_plots.plot_guessing_success_comparison(
        scenario_aggregate, figures_dir / "E4_guessing_success_comparison.png"
    )
    figure_paths["linkability_roc"] = e4_plots.plot_linkability_roc(
        pair_features, figures_dir / "E4_linkability_roc.png"
    )
    figure_paths["linkability_confusion_matrix"] = e4_plots.plot_linkability_confusion_matrix(
        link_aggregate, figures_dir / "E4_linkability_confusion_matrix.png"
    )
    figure_paths["entropy_comparison"] = e4_plots.plot_entropy_comparison(
        entropy_comparison, figures_dir / "E4_entropy_comparison.png"
    )
    figure_paths["multiple_record_leakage"] = e4_plots.plot_multiple_record_leakage(
        helper_frame, figures_dir / "E4_multiple_record_leakage.png"
    )
    for key, path in figure_paths.items():
        LOGGER.info("Wrote figure %-30s %s", key, path)

    # Frozen-artifact and dataset integrity.
    frozen_integrity = verify_frozen_outputs(frozen_before)
    dataset_sha_after = file_sha256(dataset_path)
    dataset_unchanged = dataset_sha_before == dataset_sha_after
    LOGGER.info(
        "Frozen E1/E2/E3 outputs unchanged=%s; dataset unchanged=%s",
        frozen_integrity["unchanged"],
        dataset_unchanged,
    )
    if not frozen_integrity["unchanged"] or not dataset_unchanged:
        raise RuntimeError(
            "Integrity failure: E4 modified a frozen E1/E2/E3 artifact or the dataset"
        )

    # Leakage guard: no exported column may contain a sensitive artefact.
    forbidden = _forbidden_columns(frames)
    if forbidden:
        raise RuntimeError(f"E4 export contains forbidden columns: {forbidden}")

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

    output_hashes = {
        str(path.relative_to(PROJECT_ROOT)).replace("\\", "/"): hash_file(path)
        for path in list(output_paths.values()) + list(figure_paths.values())
        if path.exists()
    }

    summary = _build_summary(
        config=config,
        run_id=run_id,
        timestamp=timestamp,
        wall_start=wall_start,
        config_hash=config_hash,
        environment=environment,
        dataset_path=dataset_path,
        dataset_report=dataset_report,
        split_summary=split_summary,
        users=users,
        features=features,
        representation=representation,
        template_info=template_info,
        code=code,
        enrolment_metadata=enrolment_metadata,
        distinct_metadata=distinct_metadata,
        scenario_headline=scenario_headline,
        scenario_aggregate=scenario_aggregate,
        entropy_frame=entropy_frame,
        entropy_aggregate=entropy_aggregate,
        entropy_comparison=entropy_comparison,
        link_aggregate=link_aggregate,
        pair_features=pair_features,
        helper_frame=helper_frame,
        tests=tests,
        frozen_integrity=frozen_integrity,
        dataset_sha_before=dataset_sha_before,
        dataset_sha_after=dataset_sha_after,
        dataset_unchanged=dataset_unchanged,
        output_paths=output_paths,
        figure_paths=figure_paths,
        output_hashes=output_hashes,
        frames=frames,
    )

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
        scenario_headline=scenario_headline,
        entropy_comparison=entropy_comparison,
    )
    LOGGER.info("Wrote report %s", report_path)

    LOGGER.info("-" * 78)
    LOGGER.info("HEADLINE")
    for scenario in ("A", "B", "C", "D", "D_compromised"):
        row = scenario_headline[
            (scenario_headline["scenario"] == scenario)
            & (scenario_headline["target_kind"] == "attempt")
        ]
        if not row.empty:
            LOGGER.info(
                "Attempt success@1000 %-14s %.4f",
                scenario,
                float(row["success_at_1000"].iloc[0]),
            )
    LOGGER.info(
        "Linkability AUC=%.4f balanced accuracy=%.4f",
        float(link_aggregate[link_aggregate["population"] == "balanced"]["auc"].iloc[0]),
        float(
            link_aggregate[link_aggregate["population"] == "balanced"][
                "balanced_accuracy"
            ].iloc[0]
        ),
    )
    LOGGER.info("Total wall time: %.2f s", summary["wall_time_s"])
    LOGGER.info("=" * 78)
    return summary


# --------------------------------------------------------------------------- #
# Dependency audit and export guard
# --------------------------------------------------------------------------- #
def _guide_present() -> bool:
    return any(PROJECT_ROOT.rglob("13ExperimentsGuide.md"))


def _commitment_implementation_present() -> bool:
    """True only if a commitment existed before the E4 reference module."""
    for path in (PROJECT_ROOT / "src").rglob("*.py"):
        if path.name in {"commitment.py"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore").lower()
        if "poseidon" in text or "commit(" in text or "commitment" in text:
            return True
    return False


def _forbidden_columns(frames: Mapping[str, pd.DataFrame]) -> list[str]:
    forbidden_terms = (
        "codeword_bits",
        "template_bits",
        "parity_bits",
        "device_secret_value",
        "secret_key",
        "private_key",
        "raw_trace",
        "recovered_template",
        "commitment_hex",
        "commitment_value",
    )
    # Scenario metadata boolean flags (not actual secret values).
    allowed_metadata = {"uses_device_secret"}
    found: list[str] = []
    for name, frame in frames.items():
        for column in frame.columns:
            lowered = str(column).lower()
            if lowered in allowed_metadata:
                continue
            if any(term in lowered for term in forbidden_terms):
                found.append(f"{name}.{column}")
            # catch any other secret-named column that isn't an allowed flag
            if "secret" in lowered and lowered not in allowed_metadata:
                if f"{name}.{column}" not in found:
                    found.append(f"{name}.{column}")
    return found


# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #
def _metric_lookup(frame: pd.DataFrame, scenario: str, target: str, metric: str) -> Any:
    rows = frame[
        (frame["scenario"] == scenario)
        & (frame["target_kind"] == target)
        & (frame["metric"] == metric)
    ]
    if rows.empty:
        return None
    return float(rows["mean"].iloc[0])


def _budget_lookup(frame: pd.DataFrame, scenario: str, target: str, budget: int) -> Any:
    rows = frame[
        (frame["scenario"] == scenario)
        & (frame["target_kind"] == target)
        & (frame["budget"] == int(budget))
    ]
    if rows.empty:
        return None
    return float(rows["pooled_success_rate"].iloc[0])


def _build_summary(**kwargs: Any) -> dict[str, Any]:
    config = kwargs["config"]
    scenario_aggregate = kwargs["scenario_aggregate"]
    entropy_aggregate = kwargs["entropy_aggregate"]
    link_aggregate = kwargs["link_aggregate"]
    pair_features = kwargs["pair_features"]
    helper_frame = kwargs["helper_frame"]
    code = kwargs["code"]
    representation = kwargs["representation"]

    scenarios = {}
    for scenario in ("A", "B", "C", "D", "D_compromised"):
        scenarios[scenario] = {
            "attempt_success": {
                str(budget): _budget_lookup(
                    scenario_aggregate, scenario, "attempt", budget
                )
                for budget in E3_COMPARABLE_BUDGETS
            },
            "template_success_at_1": _budget_lookup(
                scenario_aggregate, scenario, "template", 1
            ),
            "template_hamming_mean": _metric_lookup(
                scenario_aggregate, scenario, "template", "template_hamming"
            ),
            "bch_word_recovered_rate": _metric_lookup(
                scenario_aggregate, scenario, "template", "bch_word_recovered"
            ),
            "commitment_verified_count_mean": _metric_lookup(
                scenario_aggregate, scenario, "template", "commitment_verified_count"
            ),
            "commitment_recovery_correct_rate": _metric_lookup(
                scenario_aggregate, scenario, "template", "commitment_recovery_correct"
            ),
            "posterior_entropy_bits_mean": _metric_lookup(
                scenario_aggregate, scenario, "template", "posterior_entropy_bits"
            ),
        }

    entropy_metrics = {
        row["metric"]: {
            "value": None if pd.isna(row["value"]) else float(row["value"]),
            "ci_low": None if pd.isna(row["ci_low"]) else float(row["ci_low"]),
            "ci_high": None if pd.isna(row["ci_high"]) else float(row["ci_high"]),
        }
        for _, row in entropy_aggregate.iterrows()
    }

    link = {}
    for condition in ("independent", "distinct"):
        for population in ("full", "balanced"):
            rows = link_aggregate[
                (link_aggregate["condition"] == condition)
                & (link_aggregate["population"] == population)
            ]
            if rows.empty:
                continue
            row = rows.iloc[0]
            link[f"{condition}_{population}"] = {
                key: (None if pd.isna(row[key]) else float(row[key]))
                for key in (
                    "n_pairs",
                    "n_same",
                    "n_different",
                    "tp",
                    "fp",
                    "tn",
                    "fn",
                    "tpr",
                    "fpr",
                    "accuracy",
                    "balanced_accuracy",
                    "auc",
                    "tpr_ci_low",
                    "tpr_ci_high",
                    "fpr_ci_low",
                    "fpr_ci_high",
                    "auc_ci_low",
                    "auc_ci_high",
                )
            }

    # Helper-record comparison: one vs two records.
    helper_summary: dict[str, Any] = {}
    for condition in ("one_record", "two_records"):
        subset = helper_frame[helper_frame["condition"] == condition]
        if subset.empty:
            continue
        helper_summary[condition] = {
            "n_users": int(len(subset)),
            "candidate_count_mean": float(subset["candidate_count"].mean()),
            "intersection_count_mean": float(subset["intersection_count"].mean()),
            "rank1_rate": float(subset["rank1"].mean()),
            "template_hamming_mean": float(subset["template_hamming"].mean()),
            "bch_word_recovered_rate": float(subset["bch_word_recovered"].mean()),
            "posterior_entropy_bits_mean": float(subset["posterior_entropy_bits"].mean()),
        }

    # Structural helper-coset facts.
    structural = {
        "code_n": int(code.n),
        "code_k": int(code.k),
        "code_d": int(code.d),
        "code_t": int(code.t),
        "coset_size": int(2 ** code.k),
        "template_min_entropy_upper_bound_bits": float(code.k),
        "template_min_entropy_after_device_secret_bits": 0.0,
        "helper_xor_is_codeword_rate_all_pairs": float(
            pair_features["xor_is_codeword"].mean()
        ),
        "same_user_xor_is_codeword_rate": float(
            pair_features[pair_features["same_user"] == 1]["xor_is_codeword"].mean()
        ),
        "different_user_xor_is_codeword_rate": float(
            pair_features[pair_features["same_user"] == 0]["xor_is_codeword"].mean()
        ),
        "same_user_codeword_collision_rate": float(
            pair_features[pair_features["same_user"] == 1]["codeword_collision"].mean()
        ),
    }

    summary: dict[str, Any] = {
        "experiment": EXPERIMENT_ID,
        "run_id": kwargs["run_id"],
        "status": "completed",
        "timestamp_utc": kwargs["timestamp"],
        "wall_time_s": float(time.perf_counter() - kwargs["wall_start"]),
        "config_path": "configs/config_e4.yaml",
        "config_hash_sha256": kwargs["config_hash"],
        "base_config": config["project"]["base_config"],
        "git_commit": kwargs["environment"].get("git_commit", "unavailable"),
        "environment": kwargs["environment"],
        "dependencies": {
            "experiments_guide_present": _guide_present(),
            "experiments_guide_note": (
                "13ExperimentsGuide.md was not found anywhere in the repository. "
                "E4 follows the written E4 specification supplied with the task."
            ),
            "commitment_implementation_present_before_e4": (
                _commitment_implementation_present()
            ),
            "commitment": commitment_metadata(),
            "note": (
                "The repository had no commitment construction. E4 measures the "
                "verification structure of a labelled reference SHA-256 "
                "commitment; this is not a claim about Poseidon or the final "
                "QPriv-ZTA construction."
            ),
        },
        "dataset": {
            "path": str(config["dataset"]["path"]),
            "md5": file_md5(_resolve(config["dataset"]["path"])),
            "sha256": kwargs["dataset_sha_after"],
            "report": kwargs["dataset_report"],
            "split": kwargs["split_summary"],
            "attempts_per_split": {
                split: int(
                    sum(
                        representation.bits[user][split].shape[0]
                        for user in kwargs["users"]
                    )
                )
                for split in ("enrolment", "validation", "test")
            },
            "users": len(kwargs["users"]),
            "features": len(kwargs["features"]),
        },
        "quantizer": {
            **kwargs["template_info"],
            "primary": str(config["quantizer"]["primary"]),
            "bit_rule": str(config["quantizer"]["bit_rule"]),
            "majority_tie": int(config["quantizer"]["majority_tie"]),
        },
        "bch": {
            **code.metadata(),
            "selected_by": config["bch"]["selected_by"],
            "defensible": bool(config["bch"]["defensible"]),
            "note": (
                "E2 selected BCH_31_1_t15 but marked it not defensible "
                "(genuine 0.2225, impostor 0.3957, Youden J -0.1733). E4 "
                "reuses it unchanged; the negative result is preserved."
            ),
        },
        "enrolments": {
            "primary": kwargs["enrolment_metadata"],
            "distinct_sensitivity": kwargs["distinct_metadata"],
        },
        "attacker": {
            "budgets": [int(value) for value in config["attacker"]["budgets"]],
            "max_budget": int(config["attacker"]["max_budget"]),
            "smoothing": float(config["attacker"]["smoothing"]),
            "scenarios": list(config["attacker"]["scenarios"]),
            "target_test_attempts_used_in_fit": 0,
            "auxiliary_users_per_target": int(len(kwargs["users"]) - 1),
        },
        "scenarios": scenarios,
        "structural_leakage": structural,
        "entropy": {
            "bootstrap_resamples": int(config["entropy"]["bootstrap_resamples"]),
            "confidence": float(config["entropy"]["confidence_level"]),
            "seed": int(config["entropy"]["bootstrap_seed"]),
            "metrics": entropy_metrics,
            "comparison_rows": int(len(kwargs["entropy_comparison"])),
        },
        "linkability": {
            "bootstrap_resamples": int(config["linkability"]["bootstrap_resamples"]),
            "confidence": float(config["linkability"]["confidence_level"]),
            "seed": int(config["linkability"]["seed"]),
            "results": link,
        },
        "helper_records": helper_summary,
        "tests": kwargs["tests"],
        "integrity": {
            "frozen_outputs": kwargs["frozen_integrity"],
            "dataset_sha256_before": kwargs["dataset_sha_before"],
            "dataset_sha256_after": kwargs["dataset_sha_after"],
            "dataset_unchanged": kwargs["dataset_unchanged"],
            "raw_traces_exported": False,
            "bit_strings_exported": False,
            "templates_exported": False,
            "codewords_exported": False,
            "device_secrets_exported": False,
            "commitment_values_exported": False,
            "forbidden_columns": [],
        },
        "outputs": {
            "tables": {
                key: str(path.relative_to(PROJECT_ROOT)).replace("\\", "/")
                for key, path in kwargs["output_paths"].items()
            },
            "figures": {
                key: str(path.relative_to(PROJECT_ROOT)).replace("\\", "/")
                for key, path in kwargs["figure_paths"].items()
            },
            "sha256": kwargs["output_hashes"],
        },
        "row_counts": {
            key: int(len(frame)) for key, frame in kwargs["frames"].items()
        },
        "notes": [
            "All 51 enrolled templates are identical under the frozen E1 quantizer.",
            "Template recovery is therefore at a ceiling for every attacker view; "
            "helper data cannot be shown to add template leakage in this pipeline.",
            "BCH_31_1_t15 was selected by E2 but marked not defensible; E4 preserves "
            "that negative result.",
            "The repository had no commitment implementation and no "
            "13ExperimentsGuide.md; both gaps are reported.",
            "Attacker models use auxiliary users' enrolment data only; target test "
            "attempts are used for scoring, never fitting.",
            "Structural bounds (k bits before device-secret compromise, 0 bits after) "
            "are labelled separately from empirical estimates.",
        ],
    }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run QPriv-ZTA Experiment E4")
    parser.add_argument(
        "--config",
        default=str(PROJECT_ROOT / "configs" / "config_e4.yaml"),
        help="Path to the frozen E4 YAML configuration",
    )
    args = parser.parse_args()
    run_experiment(args.config)


if __name__ == "__main__":
    main()
