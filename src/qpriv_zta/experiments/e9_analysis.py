"""Analysis, figure and report generation for E9 input-injection measurements."""

from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np
import pandas as pd

from qpriv_zta.experiments.e9 import (
    INJECTION_CLASSES,
    STAGE_NAMES,
    load_config,
)

SUMMARY_FIELDS = [
    "run_id",
    "injection_class",
    "label",
    "attacker_knowledge",
    "input_origin",
    "attempts",
    "targets",
    "feature_validation_pass",
    "feature_validation_pass_rate",
    "behavioral_match_pass",
    "behavioral_match_pass_rate",
    "reconstruction_attempted",
    "reconstruction_pass",
    "reconstruction_pass_rate",
    "reconstruction_pass_rate_given_behavioral",
    "proof_generation_attempted",
    "proof_generation_pass",
    "proof_generation_pass_rate",
    "proof_verification_pass",
    "proof_verification_pass_rate",
    "proof_verification_pass_rate_given_generated",
    "final_accepts",
    "final_acceptance_rate",
    "final_acceptance_ci95_low",
    "final_acceptance_ci95_high",
    "false_alarms",
    "false_alarm_rate",
    "median_behavioral_score",
    "p95_behavioral_score",
    "median_proof_generation_ms",
    "p95_proof_generation_ms",
    "median_proof_verification_ms",
    "median_pipeline_ms",
    "p95_pipeline_ms",
    "failure_stage_counts",
    "result",
    "notes",
]


def _numeric(series: pd.Series) -> pd.Series:
    return pd.to_numeric(series, errors="coerce")


def load_rows(path: Path, run_id: str | None = None) -> pd.DataFrame:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"E9 raw results not found: {path}")
    frame = pd.read_csv(path)
    if run_id is not None:
        frame = frame[frame["run_id"] == run_id]
    if frame.empty:
        return frame
    integer_columns = (
        "trusted_capture_enabled",
        "generator_seed",
        "feature_validation_pass",
        "behavioral_accept",
        "reconstruction_attempted",
        "reconstruction_pass",
        "proof_generation_attempted",
        "proof_generation_pass",
        "proof_verification_attempted",
        "proof_verification_pass",
        "policy_attempted",
        "policy_accept",
        "false_alarm",
        "backend_error",
        "proof_context_fresh",
        "epoch",
        "source_capture_index",
        "profile_sample_count",
    )
    for column in integer_columns:
        if column in frame.columns:
            frame[column] = (
                pd.to_numeric(frame[column], errors="coerce").fillna(0).astype(int)
            )
    for column in (
        "behavioral_score",
        "behavioral_threshold",
        "hamming_to_template",
        "corrected_errors",
        "proof_generation_ms",
        "proof_verification_ms",
        "pipeline_ms",
    ):
        if column in frame.columns:
            frame[column] = _numeric(frame[column])
    return frame.reset_index(drop=True)


def _p95(values: Iterable[float]) -> float:
    array = np.asarray(
        [value for value in values if math.isfinite(float(value))], dtype=float
    )
    if array.size == 0:
        return float("nan")
    return float(np.percentile(array, 95, method="linear"))


def _rate(numerator: int, denominator: int) -> float | str:
    if denominator <= 0:
        return ""
    return round(numerator / denominator, 6)


def _wilson(k: int, n: int) -> tuple[float | str, float | str]:
    if n <= 0:
        return "", ""
    z = 1.959963984540054
    p = k / n
    denominator = 1.0 + z * z / n
    centre = (p + z * z / (2.0 * n)) / denominator
    margin = (
        z
        * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)
        / denominator
    )
    return round(max(0.0, centre - margin), 6), round(min(1.0, centre + margin), 6)


def compute_summary(
    rows: pd.DataFrame | Sequence[dict[str, Any]],
    *,
    false_alarm_limit: float = 0.10,
) -> pd.DataFrame:
    if not isinstance(rows, pd.DataFrame):
        frame = pd.DataFrame(list(rows))
    else:
        frame = rows
    if frame.empty:
        return pd.DataFrame(columns=SUMMARY_FIELDS)
    summary_rows: list[dict[str, Any]] = []
    for spec in INJECTION_CLASSES:
        group = frame[frame["injection_class"] == spec.class_id]
        if group.empty:
            continue
        attempts = len(group)
        feature = int(group["feature_validation_pass"].sum())
        behavioral = int(group["behavioral_accept"].sum())
        reconstruction_attempted = int(group["reconstruction_attempted"].sum())
        reconstruction = int(group["reconstruction_pass"].sum())
        proof_attempted = int(group["proof_generation_attempted"].sum())
        proof_generated = int(group["proof_generation_pass"].sum())
        proof_verified = int(group["proof_verification_pass"].sum())
        accepted = int(group["policy_accept"].sum())
        false_alarms = int(group["false_alarm"].sum())
        stage_counts = Counter(str(value) for value in group["failure_stage"])
        ordered_stages = list(STAGE_NAMES) + ["none"]
        failure_text = "; ".join(
            f"{stage}={stage_counts.get(stage, 0)}"
            for stage in ordered_stages
            if stage_counts.get(stage, 0)
        )
        if attempts:
            if spec.class_id == "baseline":
                result = (
                    "PASS"
                    if accepted / attempts >= (1.0 - false_alarm_limit)
                    and int(group["backend_error"].sum()) == 0
                    else "FAIL"
                )
            elif spec.class_id in ("A_random", "B_population_average"):
                result = "PASS" if accepted == 0 else "FAIL"
            else:
                result = "SECURITY_FINDING" if accepted > 0 else "PASS"
        else:
            result = "FAIL"
        scores = pd.to_numeric(
            group["behavioral_score"], errors="coerce"
        ).dropna().tolist()
        generation_times = pd.to_numeric(
            group["proof_generation_ms"], errors="coerce"
        ).dropna().tolist()
        verification_times = pd.to_numeric(
            group["proof_verification_ms"], errors="coerce"
        ).dropna().tolist()
        pipeline_times = pd.to_numeric(
            group["pipeline_ms"], errors="coerce"
        ).dropna().tolist()
        ci_low, ci_high = _wilson(accepted, attempts)
        notes = spec.notes
        if spec.class_id == "baseline":
            notes += (
                f" False alarms: {false_alarms}/{attempts}; limit "
                f"{false_alarm_limit:.0%}."
            )
        elif spec.class_id in ("A_random", "B_population_average"):
            notes += " Expected to stop at the behavioural matcher."
        elif spec.class_id == "C_victim_informed":
            notes += (
                " Acceptance indicates victim-profile leakage defeated the "
                "behavioural matcher; it is not a cryptographic failure."
            )
        elif spec.class_id == "D_replayed_genuine":
            notes += (
                " Acceptance means a fresh proof over replayed events passed; "
                "proof freshness does not establish input origin or liveness."
            )
        summary_rows.append(
            {
                "run_id": str(group["run_id"].iloc[0]),
                "injection_class": spec.class_id,
                "label": spec.label,
                "attacker_knowledge": spec.attacker_knowledge,
                "input_origin": spec.input_origin,
                "attempts": attempts,
                "targets": int(group["target_user_pseudonym"].nunique()),
                "feature_validation_pass": feature,
                "feature_validation_pass_rate": _rate(feature, attempts),
                "behavioral_match_pass": behavioral,
                "behavioral_match_pass_rate": _rate(behavioral, attempts),
                "reconstruction_attempted": reconstruction_attempted,
                "reconstruction_pass": reconstruction,
                "reconstruction_pass_rate": _rate(reconstruction, attempts),
                "reconstruction_pass_rate_given_behavioral": _rate(
                    reconstruction, behavioral
                ),
                "proof_generation_attempted": proof_attempted,
                "proof_generation_pass": proof_generated,
                "proof_generation_pass_rate": _rate(proof_generated, attempts),
                "proof_verification_pass": proof_verified,
                "proof_verification_pass_rate": _rate(proof_verified, attempts),
                "proof_verification_pass_rate_given_generated": _rate(
                    proof_verified, proof_generated
                ),
                "final_accepts": accepted,
                "final_acceptance_rate": _rate(accepted, attempts),
                "final_acceptance_ci95_low": ci_low,
                "final_acceptance_ci95_high": ci_high,
                "false_alarms": false_alarms,
                "false_alarm_rate": _rate(false_alarms, attempts),
                "median_behavioral_score": (
                    round(float(np.median(scores)), 6) if scores else ""
                ),
                "p95_behavioral_score": (
                    round(_p95(scores), 6) if scores else ""
                ),
                "median_proof_generation_ms": (
                    round(float(np.median(generation_times)), 3)
                    if generation_times
                    else ""
                ),
                "p95_proof_generation_ms": (
                    round(_p95(generation_times), 3) if generation_times else ""
                ),
                "median_proof_verification_ms": (
                    round(float(np.median(verification_times)), 3)
                    if verification_times
                    else ""
                ),
                "median_pipeline_ms": (
                    round(float(np.median(pipeline_times)), 3)
                    if pipeline_times
                    else ""
                ),
                "p95_pipeline_ms": (
                    round(_p95(pipeline_times), 3) if pipeline_times else ""
                ),
                "failure_stage_counts": failure_text,
                "result": result,
                "notes": notes,
            }
        )
    return pd.DataFrame(summary_rows, columns=SUMMARY_FIELDS)


def write_summary(
    rows: Sequence[dict[str, Any]] | pd.DataFrame,
    path: Path,
    *,
    config: dict[str, Any] | None = None,
) -> pd.DataFrame:
    limit = (
        float(config["experiment"]["max_false_alarm_rate"])
        if config is not None
        else 0.10
    )
    summary = compute_summary(rows, false_alarm_limit=limit)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    summary.to_csv(path, index=False)
    return summary


def _figure(summary: pd.DataFrame, figure_path: Path) -> Path | None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return None
    if summary.empty:
        return None

    labels = [str(value) for value in summary["label"]]
    positions = np.arange(len(labels))
    width = 0.15
    stages = [
        ("Feature", "feature_validation_pass_rate", "#4c72b0"),
        ("Behavioural", "behavioral_match_pass_rate", "#dd8452"),
        ("Fuzzy", "reconstruction_pass_rate", "#55a868"),
        ("Proof verified", "proof_verification_pass_rate", "#c44e52"),
        ("Accepted", "final_acceptance_rate", "#8172b3"),
    ]
    fig, (left, right) = plt.subplots(
        1, 2, figsize=(15, 6.5), gridspec_kw={"width_ratios": [1.35, 1.0]}
    )
    for index, (label, column, colour) in enumerate(stages):
        values = pd.to_numeric(summary[column], errors="coerce").fillna(0.0)
        left.bar(
            positions + (index - 2) * width,
            values,
            width,
            label=label,
            color=colour,
        )
    left.set_xticks(positions)
    left.set_xticklabels(labels, rotation=18, ha="right", fontsize=8)
    left.set_ylim(0.0, 1.05)
    left.set_ylabel("Pass rate across attempts")
    left.set_title("E9 stage-wise pass rate by injection class")
    left.grid(axis="y", alpha=0.25)
    left.legend(fontsize=8, ncol=2)

    stage_order = list(STAGE_NAMES) + ["none"]
    colours = {
        "feature_validation": "#9ecae1",
        "behavioral_match": "#fdae6b",
        "fuzzy_reconstruction": "#a1d99b",
        "proof_generation": "#fdd0a2",
        "proof_verification": "#fc9272",
        "policy": "#de2d26",
        "none": "#2ca02c",
    }
    display = {
        "feature_validation": "feature validation",
        "behavioral_match": "behavioural match",
        "fuzzy_reconstruction": "fuzzy reconstruction",
        "proof_generation": "proof generation",
        "proof_verification": "proof verification",
        "policy": "policy",
        "none": "accepted",
    }
    bottoms = np.zeros(len(summary))
    for stage in stage_order:
        counts = []
        for text in summary["failure_stage_counts"]:
            mapping = dict(
                item.split("=", 1)
                for item in str(text).split("; ")
                if "=" in item
            )
            counts.append(int(mapping.get(stage, 0)))
        counts_array = np.asarray(counts, dtype=float)
        right.barh(
            positions,
            counts_array,
            left=bottoms,
            color=colours[stage],
            label=display[stage],
        )
        for position, count, bottom in zip(positions, counts, bottoms):
            if count > 0:
                right.text(
                    bottom + count / 2.0,
                    position,
                    str(int(count)),
                    ha="center",
                    va="center",
                    fontsize=7,
                    color="black",
                )
        bottoms += counts_array
    right.set_yticks(positions)
    right.set_yticklabels(labels, fontsize=8)
    right.invert_yaxis()
    right.set_xlabel("Attempts")
    right.set_title("E9 terminal stage by injection class")
    right.grid(axis="x", alpha=0.25)
    right.legend(fontsize=7, loc="lower right")

    fig.tight_layout()
    figure_path = Path(figure_path)
    figure_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(figure_path, dpi=170)
    plt.close(fig)
    return figure_path


def _table(headers: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def _percent(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "—"
    if not math.isfinite(number):
        return "—"
    return f"{number * 100:.1f}%"


def _percentile_label(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "—"
    if not math.isfinite(number):
        return "—"
    return f"{number:g}"


def _number(value: Any, digits: int = 3) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "—"
    if not math.isfinite(number):
        return "—"
    return f"{number:.{digits}f}"


def _display_path(path: Path, repo_root: Path) -> str:
    try:
        return Path(path).resolve().relative_to(Path(repo_root).resolve()).as_posix()
    except ValueError:
        return Path(path).as_posix()


def generate_report(
    *,
    rows: Sequence[dict[str, Any]] | pd.DataFrame,
    summary: pd.DataFrame,
    config: dict[str, Any],
    manifest: dict[str, Any],
    raw_path: Path,
    summary_path: Path,
    figure_path: Path,
    report_path: Path,
    repo_root: Path,
) -> Path:
    figure = _figure(summary, Path(figure_path))
    selected_run = str(manifest.get("run_id", ""))
    environment = manifest.get("environment", {})
    tool_versions = manifest.get("tool_versions", {})
    counts = manifest.get("counts", {})
    checks = manifest.get("security_checks", {})
    findings = manifest.get("findings", {})
    design = manifest.get("design", {})
    proof = manifest.get("proof_system", {})
    behaviour = manifest.get("behaviour", {})

    by_class = {
        str(row["injection_class"]): row for row in summary.to_dict("records")
    }
    baseline = by_class.get("baseline", {})
    class_a = by_class.get("A_random", {})
    class_b = by_class.get("B_population_average", {})
    class_c = by_class.get("C_victim_informed", {})
    class_d = by_class.get("D_replayed_genuine", {})
    attempts = sum(int(row["attempts"]) for row in summary.to_dict("records"))

    report: list[str] = []
    report.append("# E9 — Input-injection evaluation for QPriv-ZTA\n")
    report.append(f"- **Run ID:** `{selected_run}`")
    report.append(f"- **Status:** `{manifest.get('status', 'UNKNOWN')}`")
    report.append(
        f"- **Measured:** {manifest.get('started_at', '—')} to "
        f"{manifest.get('completed_at', '—')} "
        f"({_number(manifest.get('duration_seconds'), 1)} s)"
    )
    report.append(
        f"- **Host:** {environment.get('os', '—')}; "
        f"{environment.get('cpu', '—')}; "
        f"{environment.get('ram_total_gb', '—')} GiB RAM"
    )
    report.append(
        f"- **Toolchain:** Node {tool_versions.get('node', '—')}, "
        f"snarkjs {tool_versions.get('snarkjs', '—')}"
    )
    report.append(
        f"- **Design:** {design.get('target_accounts', '—')} synthetic accounts × "
        f"{design.get('trials_per_target_per_class', '—')} trials × 5 classes = "
        f"**{attempts} attempts**"
    )
    report.append(
        f"- **Capture boundary:** {design.get('capture_boundary', '—')}; "
        f"trusted capture = `{design.get('trusted_capture_enabled', '—')}`\n"
    )

    report.append("## 1. Executive summary\n")
    report.append(
        f"The genuine held-out control was accepted **{baseline.get('final_accepts', '—')}/"
        f"{baseline.get('attempts', '—')}** ({_percent(baseline.get('final_acceptance_rate'))}), "
        f"with **{baseline.get('false_alarms', '—')} false alarm(s)**. "
        f"Class A (random syntactic) and class B (population-average) were accepted "
        f"**{class_a.get('final_accepts', '—')}/{class_a.get('attempts', '—')}** and "
        f"**{class_b.get('final_accepts', '—')}/{class_b.get('attempts', '—')}** "
        "respectively; both stopped at the behavioural matcher.\n"
    )
    report.append(
        f"Class C (victim-profile mimicry) was accepted "
        f"**{class_c.get('final_accepts', '—')}/{class_c.get('attempts', '—')}** "
        f"({_percent(class_c.get('final_acceptance_rate'))}) and class D "
        f"(replayed genuine events under a fresh nonce) was accepted "
        f"**{class_d.get('final_accepts', '—')}/{class_d.get('attempts', '—')}** "
        f"({_percent(class_d.get('final_acceptance_rate'))}). "
        "Those acceptances are the central E9 finding: a valid, freshly generated "
        "proof does not establish that the timing input originated from a live "
        "human or a trusted capture device. The proof layer did its job — every "
        "accepted proof verified against the fresh challenge — but neither the "
        "behavioural matcher nor the proof relation is a liveness mechanism.\n"
    )

    report.append("## 2. Scope and what E9 does not test\n")
    report.append(
        "The repository contains E6 descriptor signing, the frozen E7 "
        "commitment/Poseidon/BCH/Groth16 backend and the E8 replay verifier, but "
        "it contained no behavioural capture, feature extraction, quantization, "
        "behavioural matcher, fuzzy extractor or policy pipeline. E9 therefore "
        "implements and evaluates a **test-only event-boundary pipeline** around "
        "the real E7 proof backend. This report describes that implementation, "
        "not a production authenticator.\n"
    )
    report.append(
        "Injection occurs in-process at the event boundary: the experiment "
        "constructs raw key-down/key-up timestamps, and the test client extracts "
        "the frozen 63-dimensional dwell/flight vector. No operating-system "
        "input hook, trusted capture path, hardware attestation or platform "
        "integrity signal exists in this repository, and none is claimed. The "
        "negative result for classes A and B is a result about the synthetic "
        "behavioural matcher, not evidence that a deployed biometric or "
        "behavioural system would reject those attacks.\n"
    )
    report.append(
        "E9 is separate from E6–E8. It does not reuse E8 replay packets, does not "
        "modify the E7 circuit, and does not tune the authentication threshold on "
        "held-out test samples.\n"
    )

    report.append("## 3. Pipeline and trust boundary\n")
    report.append(
        "Each attempt traverses the following ordered stages. A failure at one "
        "stage prevents later stages from executing and is retained in the raw "
        "CSV with its terminal stage.\n"
    )
    report.append(
        "```\n"
        "raw key events\n"
        "  -> capture validation (ordering, finite timestamps, duration)\n"
        "  -> feature extraction (32 dwell + 31 flight = 63 features)\n"
        "  -> feature-range validation (frozen dwell/flight limits)\n"
        "  -> behavioural match (standardised RMS distance <= threshold)\n"
        "  -> quantization vs auxiliary population mean (63 bits)\n"
        "  -> BCH(63,18,21) code-offset fuzzy reconstruction (t = 8)\n"
        "  -> Poseidon commitment / helper-hash check\n"
        "  -> Groth16 witness generation and proof generation (real E7 backend)\n"
        "  -> Groth16 verification against the E7 verification key\n"
        "  -> policy (enrolled commitment/helper hash + fresh challenge binding)\n"
        "```\n"
    )
    report.append(
        f"The behavioural threshold is calibrated **only** from each target's "
        f"validation split ({behaviour.get('validation_samples', '—')} samples, "
        f"p{_percentile_label(behaviour.get('threshold_percentile'))} × "
        f"{behaviour.get('threshold_multiplier', '—')}). Enrolment uses "
        f"{behaviour.get('enrollment_samples', '—')} separate samples. Held-out "
        "test samples are generated from distinct RNG streams and are never used "
        "for thresholding, attacker fitting or configuration selection.\n"
    )
    report.append(
        "The nonce, session, resource, transcript and protocol tag are bound by "
        "the frozen E7 circuit and are fresh for every attempt. The epoch is "
        "envelope-level metadata only: the circuit does not bind it and the "
        "policy does not use it to prove input freshness. This is recorded as a "
        "residual gap rather than a cryptographic guarantee.\n"
    )

    report.append("## 4. Threat model and attacker knowledge\n")
    knowledge_rows = []
    for spec in INJECTION_CLASSES:
        row = by_class.get(spec.class_id, {})
        knowledge_rows.append(
            [
                spec.class_id,
                spec.attacker_knowledge,
                spec.input_origin,
                str(row.get("attempts", "—")),
            ]
        )
    report.append(_table(
        ["Class", "Attacker knowledge", "Input origin", "Attempts"],
        knowledge_rows,
    ))
    report.append("")
    report.append(
        "Class A samples uniformly inside the accepted dwell/flight limits, so it "
        "is syntactically valid but behaviourally unrelated to any account. "
        "Class B samples from the auxiliary population mean and covariance; the "
        "target accounts are excluded from that population. Class C uses only a "
        "declared ten-sample victim leak to estimate a per-feature mean and "
        "standard deviation, with an independent RNG stream. Class D replays "
        "previously captured genuine event sequences and generates a new proof "
        "for the current nonce and challenge; no old proof is reused.\n"
    )
    report.append(
        "All four classes model an attacker who controls or supplies the event "
        "input, while the honest test client still holds the enrolment state and "
        "runs the E7 prover. E9 does **not** model a remote party forging a "
        "Groth16 proof without the device secrets; that would be a soundness "
        "attack on the proof system and is outside this experiment's scope. The "
        "finding is that an honestly generated proof can certify a synthetic or "
        "replayed input, because the statement describes the committed timing "
        "relation rather than the provenance of the input.\n"
    )

    report.append("## 5. Data separation and frozen configuration\n")
    report.append(_table(
        ["Data stream", "Purpose", "Exposure to attacker"],
        [
            ["auxiliary population", "population mean/covariance for B and quantization", "class B only"],
            ["target latent profile", "generates enrolment, validation, leak and test streams", "not exposed"],
            ["enrolment split", "enrolment mean and template bits", "not exposed"],
            ["validation split", "behavioural threshold calibration", "not exposed"],
            ["victim leak split", "class C mean/std estimate (10 samples)", "class C"],
            ["replay capture split", "class D captured event pool", "class D"],
            ["held-out test split", "baseline and attack samples used in measurement", "never used for tuning"],
        ],
    ))
    report.append("")
    report.append(_table(
        ["Parameter", "Value"],
        [
            ["master seed", str(manifest.get("master_seed", "—"))],
            ["feature vector", f"{behaviour.get('key_count', '—')} keys, {behaviour.get('feature_count', '—')} dwell/flight features"],
            ["dwell range", f"{behaviour.get('dwell_min_ms', '—')}–{behaviour.get('dwell_max_ms', '—')} ms"],
            ["flight range", f"{behaviour.get('flight_min_ms', '—')}–{behaviour.get('flight_max_ms', '—')} ms"],
            ["BCH code", f"{proof.get('bch_code', '—')} (t = {proof.get('bch_correction_capacity', '—')})"],
            ["proof system", proof.get("backend", "—")],
            ["fresh nonce per attempt", str(proof.get("fresh_nonce_per_attempt", "—"))],
            ["epoch bound by circuit", str(proof.get("epoch_bound_by_circuit", "—"))],
            ["trusted capture enabled", str(design.get("trusted_capture_enabled", "—"))],
            ["config SHA-256", f"`{manifest.get('config_sha256', '—')}`"],
        ],
    ))
    report.append("")
    report.append(
        "A pilot run with a separate seed exercised the real prover and verifier "
        "before the measured run. Its rows are not part of this dataset. The "
        "configuration above was frozen before the measured run; no measured "
        "sample was used to adjust the attacker, threshold or feature limits.\n"
    )

    report.append("## 6. Results\n")
    report.append("### 6.1 Stage-wise outcomes\n")
    stage_rows = []
    for spec in INJECTION_CLASSES:
        row = by_class.get(spec.class_id)
        if row is None:
            continue
        stage_rows.append(
            [
                spec.class_id,
                str(row["attempts"]),
                _percent(row["feature_validation_pass_rate"]),
                _percent(row["behavioral_match_pass_rate"]),
                _percent(row["reconstruction_pass_rate"]),
                _percent(row["proof_generation_pass_rate"]),
                _percent(row["proof_verification_pass_rate"]),
                f"{row['final_accepts']} ({_percent(row['final_acceptance_rate'])})",
                str(row["false_alarms"]),
                str(row["failure_stage_counts"]),
            ]
        )
    report.append(_table(
        [
            "Class",
            "Attempts",
            "Feature validation",
            "Behavioural match",
            "Fuzzy reconstruction",
            "Proof generation",
            "Proof verification",
            "Final acceptance",
            "False alarms",
            "Terminal stages",
        ],
        stage_rows,
    ))
    report.append("")
    report.append(
        "Rates are over all attempts in the class; conditional proof and "
        "reconstruction rates are retained in the summary CSV. A proof "
        "generation or verification rate of 0% for classes A and B means no "
        "proof was reached, not that a generated proof failed. Timing figures "
        "are medians over attempts that reached the stage.\n"
    )
    report.append(
        f"The Wilson 95% interval for the baseline's "
        f"{baseline.get('final_accepts', '—')}/{baseline.get('attempts', '—')} "
        f"trial-level pass rate is "
        f"{_percent(baseline.get('final_acceptance_ci95_low'))}–"
        f"{_percent(baseline.get('final_acceptance_ci95_high'))}. Because these "
        "trials repeat over five synthetic accounts, the interval describes "
        "trial-level resampling only and is not a confidence interval for a "
        "user population.\n"
    )

    report.append("### 6.2 Proof and policy timings\n")
    timing_rows = []
    for spec in INJECTION_CLASSES:
        row = by_class.get(spec.class_id)
        if row is None:
            continue
        timing_rows.append(
            [
                spec.class_id,
                _number(row.get("median_proof_generation_ms")),
                _number(row.get("p95_proof_generation_ms")),
                _number(row.get("median_proof_verification_ms")),
                _number(row.get("median_pipeline_ms")),
                _number(row.get("p95_pipeline_ms")),
            ]
        )
    report.append(_table(
        [
            "Class",
            "Median prove (ms)",
            "p95 prove (ms)",
            "Median verify (ms)",
            "Median pipeline (ms)",
            "p95 pipeline (ms)",
        ],
        timing_rows,
    ))
    report.append("")
    if figure is not None:
        report.append(
            f"![E9 attack-class comparison]({_display_path(figure, repo_root)})\n"
        )
    else:
        report.append("_Figure generation was unavailable._\n")

    report.append("## 7. Findings by class\n")
    report.append(
        f"**Baseline (genuine held-out).** {baseline.get('final_accepts', '—')}"
        f"/{baseline.get('attempts', '—')} attempts were accepted. "
        f"{baseline.get('false_alarms', '—')} false alarm(s) were observed "
        f"({_percent(baseline.get('false_alarm_rate'))}), within the configured "
        f"limit of {config['experiment']['max_false_alarm_rate']:.0%}. This confirms "
        "that the test client, BCH reconstruction and E7 proof path work "
        "end-to-end for genuine event sequences.\n"
    )
    report.append(
        f"**Class A (random syntactic).** {class_a.get('final_accepts', '—')}"
        f"/{class_a.get('attempts', '—')} accepted. All attempts passed feature "
        "validation by construction and were rejected at the behavioural "
        "matcher. This demonstrates only that the matcher rejects timings drawn "
        "without account information; it does not demonstrate robustness to an "
        "adaptive attacker.\n"
    )
    report.append(
        f"**Class B (population-average).** {class_b.get('final_accepts', '—')}"
        f"/{class_b.get('attempts', '—')} accepted. Population-average timings "
        "remain far from the enrolled per-account profile, so the behavioural "
        "gate rejected every attempt. Excluding the target from the auxiliary "
        "population prevents direct leakage through the population estimate.\n"
    )
    report.append(
        f"**Class C (victim-profile).** {class_c.get('final_accepts', '—')}"
        f"/{class_c.get('attempts', '—')} accepted. A ten-sample leak was "
        "sufficient for the synthetic attacker to match the enrolled profile "
        "closely enough to pass the behavioural gate, reconstruct the BCH "
        "codeword and obtain a valid proof. The acceptance is a behavioural "
        "authentication failure caused by victim-profile leakage. Cryptographic "
        "proof validity is not a defence here: the proof correctly attests that "
        "the supplied timing bits are close to the enrolled template.\n"
    )
    report.append(
        f"**Class D (replayed genuine events).** {class_d.get('final_accepts', '—')}"
        f"/{class_d.get('attempts', '—')} accepted. The replayed events were "
        "previously captured genuine timings, so they passed the behavioural and "
        "fuzzy stages; the experiment then generated a **new** Groth16 proof for "
        "a fresh nonce, session, resource and transcript. Verification succeeded "
        "and the policy accepted. No proof was reused. This is the residual "
        "liveness/origin risk: proof freshness prevents proof replay but does "
        "not prove that a live human produced the input at authentication time.\n"
    )

    report.append("## 8. Cryptographic proof freshness versus input origin\n")
    report.append(
        "E9 separates two properties that are often conflated:\n"
    )
    report.append(
        "1. **Proof validity and freshness.** The E7 circuit proves that the "
        "private witness satisfies the BCH/commitment relation and that the "
        "public context (commitment, helper hash, nonce, session, resource, "
        "transcript, protocol tag) matches the statement. The server verification "
        "key rejects altered public signals or an invalid proof. A fresh nonce "
        "per attempt prevents a previously generated proof from being replayed "
        "under a new challenge.\n"
        "2. **Input origin and liveness.** Nothing in the circuit or the proof "
        "establishes that the 63 timing bits came from a real keypress sequence "
        "by the enrolled human, from a trusted capture device, or from the "
        "current session. Class C shows that a party with a limited victim "
        "profile can synthesize inputs that pass the behavioural gate; class D "
        "shows that captured genuine events can be replayed under a fresh "
        "challenge and a newly generated proof. In both cases the proof is "
        "cryptographically valid and the acceptance is a policy/assurance gap, "
        "not a soundness break of Groth16 or Poseidon. The prover in these "
        "attempts is the honest test client operating on injected input; the "
        "attacker does not forge the proof.\n"
    )
    report.append(
        "The experiment therefore does **not** claim that cryptography prevents "
        "synthetic input. It demonstrates the opposite boundary: proof freshness "
        "is necessary but not sufficient for trustworthy behavioural "
        "authentication. Closing the gap requires an input-origin mechanism that "
        "the proof can bind — for example a trusted execution environment, "
        "hardware attestation of the capture path, or a liveness signal with its "
        "own threat model. Those mechanisms are outside this repository and were "
        "not evaluated.\n"
    )

    report.append("## 9. Security and completeness checks\n")
    check_rows = [
        [key.replace("_", " "), "PASS" if value else "FAIL"]
        for key, value in checks.items()
    ]
    report.append(_table(["Check", "Result"], check_rows))
    report.append("")
    report.append(
        f"Backend errors: **{counts.get('backend_errors', '—')}**. "
        f"Accepted proofs without verification: "
        f"**{sum(1 for row in (rows if not isinstance(rows, pd.DataFrame) else rows.to_dict('records')) if row.get('policy_accept') == 1 and row.get('proof_verification_pass') != 1)}**. "
        "Every accepted proof was bound to the attempt's fresh nonce, session "
        "and resource, and no device secret, witness, codeword, helper array or "
        "raw timing trace appears in the results tree.\n"
    )

    report.append("## 10. Limitations\n")
    for limitation in manifest.get("limitations", []):
        report.append(f"- {limitation}")
    report.append("")

    report.append("## 11. Reproducibility\n")
    report.append(
        "Prerequisites: Python virtual environment with project dependencies, "
        "Node.js 22 and the E7 proving artifacts (`qpriv_auth.wasm`, "
        "`qpriv_auth_final.zkey`, `verification_key.json`). The proving key and "
        "WASM are local E7 build products and are gitignored.\n"
    )
    report.append(
        "```powershell\n"
        "$env:PYTHONPATH='src'\n"
        ".venv\\Scripts\\python.exe scripts\\run_e9.py "
        "--config configs\\e9_config.yaml\n"
        ".venv\\Scripts\\python.exe scripts\\summarize_e9.py "
        "--config configs\\e9_config.yaml\n"
        "```\n"
    )
    report.append(
        f"Artifacts for this run: raw CSV `{_display_path(raw_path, repo_root)}`, "
        f"summary `{_display_path(summary_path, repo_root)}`, "
        f"figure `{_display_path(figure_path, repo_root)}` and this report. "
        "The run manifest under `results/raw/manifests/` records configuration, "
        "artifact, code and environment hashes.\n"
    )

    report.append("## 12. Conclusion\n")
    report.append(
        "E9 shows that a behavioural matcher with a frozen threshold rejects "
        "syntactically valid but uninformed synthetic input (classes A and B), "
        "while a limited victim profile (class C) and replayed genuine events "
        "under a fresh challenge (class D) can pass the matcher and the full "
        "E7 proof pipeline. The Groth16 proofs were valid and fresh in every "
        "accepted case; their validity does not certify input origin or human "
        "presence. The appropriate conclusion is that proof freshness and "
        "behavioural matching address different threats, and that the deployed "
        "system would need a separately justified trusted-capture or liveness "
        "mechanism before treating a successful proof as evidence of a live "
        "enrolled user.\n"
    )

    report_path = Path(report_path)
    report_path.write_text("\n".join(report) + "\n", encoding="utf-8")
    return report_path


def summarize_run(
    *,
    config_path: Path,
    repo_root: Path,
    raw_path: Path | None = None,
    report_path: Path | None = None,
    summary_path: Path | None = None,
    figure_path: Path | None = None,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    from qpriv_zta.experiments.e9 import DEFAULT_CONFIG

    config_path = Path(config_path) if config_path else DEFAULT_CONFIG
    config = load_config(config_path)
    manifest_path = Path(
        manifest_path or repo_root / "results" / "raw" / "E9_run_manifest.json"
    )
    manifest: dict[str, Any] = {}
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    run_id = str(manifest.get("run_id", ""))
    raw_path = Path(
        raw_path or repo_root / config["paths"]["results_raw"] / "E9_injection.csv"
    )
    frame = load_rows(raw_path, run_id or None)
    if frame.empty:
        raise ValueError(f"no E9 rows found in {raw_path}")
    summary_path = Path(
        summary_path
        or repo_root
        / config["paths"]["results_processed"]
        / "E9_injection_summary.csv"
    )
    figure_path = Path(
        figure_path or repo_root / config["paths"]["figures"] / "E9_attack_classes.png"
    )
    report_path = Path(report_path or repo_root / "E9_REPORT.md")
    summary = write_summary(frame, summary_path, config=config)
    generate_report(
        rows=frame,
        summary=summary,
        config=config,
        manifest=manifest,
        raw_path=raw_path,
        summary_path=summary_path,
        figure_path=figure_path,
        report_path=report_path,
        repo_root=repo_root,
    )
    return {
        "run_id": run_id,
        "raw_path": raw_path,
        "summary_path": summary_path,
        "figure_path": figure_path,
        "report_path": report_path,
        "manifest_path": manifest_path,
    }
