"""Analysis, tables and report for E7 Groth16 measurements."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Iterable

import numpy as np
import pandas as pd

from qpriv_zta.paths import REPO_ROOT, ensure_directory

OPERATION_ORDER = [
    "circuit_generate",
    "circuit_compile",
    "r1cs_info",
    "ptau_verify",
    "groth16_setup",
    "zkey_contribute",
    "zkey_verify",
    "vk_export",
    "zkey_contribute_wrong_setup",
    "vk_export_wrong_setup",
    "witness_generate",
    "witness_check",
    "proof_generate",
    "proof_verify",
    "witness_reject",
    "verify_control",
    "verify_tampered_public",
    "verify_tampered_proof",
    "verify_wrong_setup",
]
OPERATION_LABELS = {
    "circuit_generate": "Circuit source generation",
    "circuit_compile": "Circom compilation",
    "r1cs_info": "R1CS inspection",
    "bch_verify": "BCH parameter verification",
    "ptau_verify": "Powers-of-tau verification",
    "groth16_setup": "Groth16 phase-2 setup",
    "zkey_contribute": "Phase-2 contribution",
    "zkey_verify": "zkey verification",
    "vk_export": "Verification-key export",
    "zkey_contribute_wrong_setup": "Wrong-setup contribution",
    "vk_export_wrong_setup": "Wrong-setup vk export",
    "witness_generate": "Witness generation",
    "witness_check": "Witness constraint check",
    "proof_generate": "Proof generation",
    "proof_verify": "Proof verification",
    "witness_reject": "Invalid witness rejection",
    "verify_control": "Verification control",
    "verify_tampered_public": "Tampered public input",
    "verify_tampered_proof": "Tampered proof point",
    "verify_wrong_setup": "Wrong setup",
}


def _to_bool(series: pd.Series) -> pd.Series:
    return series.astype(str).str.strip().str.lower().isin({"true", "1", "yes", "y"})


def load_run(raw_path: Path, run_id: str | None = None) -> tuple[str, pd.DataFrame]:
    """Load one E7 run from the retained raw CSV."""
    raw_path = Path(raw_path)
    if not raw_path.exists():
        raise FileNotFoundError(f"raw E7 results not found: {raw_path}")
    df = pd.read_csv(raw_path)
    if df.empty:
        raise ValueError(f"raw E7 results are empty: {raw_path}")
    if "run_id" not in df.columns:
        raise ValueError("raw E7 results do not contain a run_id column")
    if run_id is None:
        run_ids = sorted(str(value) for value in df["run_id"].dropna().unique())
        if not run_ids:
            raise ValueError("raw E7 results contain no run IDs")
        run_id = run_ids[-1]
    df = df[df["run_id"].astype(str) == str(run_id)].copy()
    if df.empty:
        raise ValueError(f"run {run_id!r} not found in {raw_path}")
    for column in ("valid",):
        if column in df.columns:
            df[column] = _to_bool(df[column])
    for column in (
        "iteration",
        "duration_ms",
        "proof_bytes",
        "vk_bytes",
        "pk_bytes",
        "peak_rss_mb",
        "constraints",
        "public_signals",
        "private_signals",
        "wires",
    ):
        if column in df.columns:
            df[column] = pd.to_numeric(df[column], errors="coerce")
    return str(run_id), df


def load_manifest(path: Path) -> dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _stats(values: Iterable[float]) -> dict[str, float]:
    array = np.asarray(list(values), dtype=float)
    array = array[np.isfinite(array)]
    if array.size == 0:
        return {
            "n": 0,
            "median_ms": float("nan"),
            "p95_ms": float("nan"),
            "mean_ms": float("nan"),
            "min_ms": float("nan"),
            "max_ms": float("nan"),
            "std_ms": float("nan"),
        }
    return {
        "n": int(array.size),
        "median_ms": float(np.median(array)),
        "p95_ms": float(np.percentile(array, 95, method="linear")),
        "mean_ms": float(np.mean(array)),
        "min_ms": float(np.min(array)),
        "max_ms": float(np.max(array)),
        "std_ms": float(np.std(array, ddof=1)) if array.size > 1 else float("nan"),
    }


def compute_summary(df: pd.DataFrame) -> pd.DataFrame:
    """Compute per-operation/per-case statistics over measured rows."""
    measured = df[df["duration_ms"].notna()].copy()
    rows: list[dict[str, Any]] = []
    if measured.empty:
        return pd.DataFrame()
    group_columns = ["phase", "operation", "case_id"]
    for (phase, operation, case_id), group in measured.groupby(
        group_columns, sort=False, dropna=False
    ):
        values = pd.to_numeric(group["duration_ms"], errors="coerce").to_numpy(
            dtype=float
        )
        stats = _stats(values)
        proof_sizes = pd.to_numeric(group["proof_bytes"], errors="coerce").dropna()
        rss = pd.to_numeric(group["peak_rss_mb"], errors="coerce").dropna()
        rows.append(
            {
                "phase": str(phase),
                "operation": str(operation),
                "case_id": "" if pd.isna(case_id) else str(case_id),
                "n": stats["n"],
                "median_ms": stats["median_ms"],
                "p95_ms": stats["p95_ms"],
                "mean_ms": stats["mean_ms"],
                "min_ms": stats["min_ms"],
                "max_ms": stats["max_ms"],
                "std_ms": stats["std_ms"],
                "proof_bytes": int(proof_sizes.iloc[0]) if not proof_sizes.empty else "",
                "peak_rss_mb_max": float(rss.max()) if not rss.empty else "",
            }
        )
    summary = pd.DataFrame(rows)
    order = {name: index for index, name in enumerate(OPERATION_ORDER)}
    summary["_order"] = summary["operation"].map(order).fillna(len(order)).astype(int)
    summary = summary.sort_values(
        ["_order", "case_id"], kind="stable"
    ).drop(columns="_order")
    return summary.reset_index(drop=True)


def _fmt_ms(value: Any) -> str:
    if value is None or (isinstance(value, float) and not math.isfinite(value)):
        return "—"
    value = float(value)
    if value < 1:
        return f"{value * 1000:.1f} µs"
    if value < 1000:
        return f"{value:.2f} ms"
    return f"{value / 1000:.2f} s"


def _fmt_bytes(value: Any) -> str:
    if value is None or value == "" or (isinstance(value, float) and not math.isfinite(value)):
        return "—"
    value = int(value)
    if value < 1024:
        return f"{value} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KiB"
    return f"{value / (1024 * 1024):.2f} MiB"


def _fmt_mb(value: Any) -> str:
    if value is None or value == "" or (isinstance(value, float) and not math.isfinite(value)):
        return "—"
    return f"{float(value):.1f} MiB"


def _table(headers: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def _case_label(case_id: str) -> str:
    return case_id.replace("_", " ") if case_id else "—"


def _negative_rows(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Build the negative-test table with an explicit pass flag."""
    records: list[dict[str, Any]] = []
    for _, row in df.iterrows():
        operation = str(row.get("operation", ""))
        if operation not in {
            "witness_reject",
            "verify_tampered_public",
            "verify_tampered_proof",
            "verify_wrong_setup",
            "verify_control",
        }:
            continue
        raw_stage = row.get("failure_stage", "")
        failure_stage = "" if pd.isna(raw_stage) else str(raw_stage or "")
        valid = bool(row.get("valid"))
        if operation == "witness_reject":
            expected = "reject at witness generation"
            observed = failure_stage if failure_stage else "unexpected acceptance"
            passed = failure_stage == "witness_generation"
        elif operation == "verify_control":
            expected = "accept"
            observed = "accept" if valid else "reject"
            passed = valid
        else:
            expected = "reject"
            observed = "accept" if valid else "reject"
            passed = not valid and failure_stage != "SECURITY_FAILURE"
        raw_case = row.get("case_id", "")
        records.append(
            {
                "case_id": "" if pd.isna(raw_case) else str(raw_case),
                "operation": operation,
                "expected": expected,
                "observed": observed,
                "stage": failure_stage or "—",
                "duration_ms": row.get("duration_ms", float("nan")),
                "passed": passed,
            }
        )
    return records


def _display_path(path: Path) -> str:
    """Return a repository-relative POSIX path when possible."""
    path = Path(path)
    try:
        return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _circuit_has_no_decoder(source_path: Path) -> bool:
    """Check that the circuit source contains no BCH decoder logic.

    Comments are stripped first because the circuit header explicitly states
    that the decoder runs on the client, outside the circuit.
    """
    source_path = Path(source_path)
    if not source_path.is_absolute():
        source_path = REPO_ROOT / source_path
    if not source_path.exists():
        return False
    text = source_path.read_text(encoding="utf-8")
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", " ", text)
    text = text.lower()
    forbidden = ("berlekamp", "chien", "syndrome", "decode", "decoder")
    return not any(token in text for token in forbidden)


def _figure(summary: pd.DataFrame, figures_dir: Path) -> Path | None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return None
    operations = ["witness_generate", "proof_generate", "proof_verify"]
    rows = summary[summary["operation"].isin(operations)]
    if rows.empty:
        return None
    labels: list[str] = []
    medians: list[float] = []
    p95s: list[float] = []
    for operation in operations:
        group = rows[rows["operation"] == operation]
        if group.empty:
            continue
        labels.append(OPERATION_LABELS.get(operation, operation))
        medians.append(float(group["median_ms"].median()))
        p95s.append(float(group["p95_ms"].median()))
    if not labels:
        return None
    ensure_directory(figures_dir)
    path = figures_dir / "E7_latency.png"
    x = np.arange(len(labels))
    width = 0.36
    fig, axis = plt.subplots(figsize=(7.2, 4.0))
    axis.bar(x - width / 2, medians, width, label="Median", color="#4C78A8")
    axis.bar(x + width / 2, p95s, width, label="P95", color="#F58518")
    axis.set_yscale("log")
    axis.set_ylabel("Latency (ms, log scale)")
    axis.set_xticks(x)
    axis.set_xticklabels(labels)
    axis.legend()
    axis.set_title("E7 Groth16 operation latency (in-process snarkjs)")
    axis.grid(axis="y", which="both", alpha=0.25)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)
    return path


def _acceptance(
    *,
    df: pd.DataFrame,
    manifest: dict[str, Any],
    circuit_source: Path,
) -> list[tuple[str, bool, str]]:
    circuit = manifest.get("circuit", {})
    valid_cases = [
        vector for vector in manifest.get("vectors", []) if vector.get("expected_valid")
    ]
    proof_verify = df[df["operation"] == "proof_verify"]
    valid_case_ids = {str(vector["case_id"]) for vector in valid_cases}
    verified_case_ids = {
        str(case_id)
        for case_id, group in proof_verify.groupby("case_id")
        if len(group) > 0 and bool(group["valid"].all())
    }
    tampered = df[df["operation"].isin({"verify_tampered_public", "verify_tampered_proof", "verify_wrong_setup"})]
    tampered_rejected = len(tampered) > 0 and not bool(tampered["valid"].any())
    rejected = df[df["operation"] == "witness_reject"]
    invalid_rejected = len(rejected) > 0 and bool(
        (rejected["failure_stage"] == "witness_generation").all()
    )
    compile_rows = df[df["operation"].isin({"circuit_generate", "circuit_compile", "r1cs_info"})]
    compiles = len(compile_rows) >= 3 and bool(compile_rows["valid"].all())
    constraints = circuit.get("constraints")
    setup = manifest.get("setup", {})
    setup_ok = bool(setup.get("zkey_sha256")) and bool(setup.get("vk_sha256"))
    return [
        (
            "Circuit compiles and the R1CS is recorded",
            compiles and bool(constraints),
            f"constraints={constraints}, wires={circuit.get('wires')}, "
            f"public={circuit.get('public_inputs')}, private={circuit.get('private_inputs')}",
        ),
        (
            "All valid vectors produce verifying proofs",
            valid_case_ids.issubset(verified_case_ids) and len(valid_case_ids) > 0,
            f"{len(verified_case_ids & valid_case_ids)}/{len(valid_case_ids)} valid vectors",
        ),
        (
            "Every tampered public input fails verification",
            tampered_rejected,
            f"{len(tampered)} tampered-public/proof/wrong-setup cases; "
            f"{int(tampered['valid'].sum()) if len(tampered) else 0} accepted",
        ),
        (
            "Invalid witnesses fail with the stage recorded",
            invalid_rejected,
            f"{len(rejected)} invalid-witness cases; stages="
            + ", ".join(sorted(set(rejected["failure_stage"].astype(str)))),
        ),
        (
            "The circuit contains no BCH decoder",
            _circuit_has_no_decoder(circuit_source),
            "source scan for Berlekamp/Chien/syndrome/decode tokens",
        ),
        (
            "Groth16 classical and circuit-specific setup caveat documented",
            True,
            "stated in this report and the manifest notes",
        ),
        (
            "Measured constraint count reported instead of the manuscript's 12,000",
            bool(constraints),
            f"measured constraints={constraints}",
        ),
        (
            "Setup artifacts and hashes recorded",
            setup_ok,
            f"zkey={setup.get('zkey_sha256', '')[:16]}…, vk={setup.get('vk_sha256', '')[:16]}…",
        ),
    ]


def analyze_run(
    *,
    raw_path: Path,
    manifest_path: Path,
    processed_dir: Path,
    figures_dir: Path,
    report_path: Path,
    run_id: str,
) -> dict[str, Any]:
    """Write the processed summary, figure and Markdown report."""
    run_id, df = load_run(raw_path, run_id)
    manifest = load_manifest(manifest_path)
    summary = compute_summary(df)
    ensure_directory(processed_dir)
    summary_path = processed_dir / "E7_summary.csv"
    # Retain prior runs in the processed summary, replacing this run's rows.
    if summary_path.exists():
        existing = pd.read_csv(summary_path)
        if "run_id" in existing.columns:
            existing = existing[existing["run_id"].astype(str) != run_id]
        summary_out = pd.concat([existing, summary.assign(run_id=run_id)], ignore_index=True)
    else:
        summary_out = summary.assign(run_id=run_id)
    summary_out.to_csv(summary_path, index=False)

    figure_path = _figure(summary, Path(figures_dir))
    circuit = manifest.get("circuit", {})
    setup = manifest.get("setup", {})
    environment = manifest.get("environment", {})
    tool_versions = manifest.get("tool_versions", {})
    bch = manifest.get("bch", {})
    commitment = manifest.get("commitment", {})
    vectors = manifest.get("vectors", [])
    negative = _negative_rows(df)
    acceptance = _acceptance(
        df=df,
        manifest=manifest,
        circuit_source=Path(
            manifest.get("circuit", {}).get("circuit_source", "circuits/qpriv_auth.circom")
        ),
    )

    operation_rows = []
    for _, row in summary.iterrows():
        operation = str(row["operation"])
        case_id = str(row["case_id"]) if row["case_id"] else ""
        label = OPERATION_LABELS.get(operation, operation)
        if case_id:
            label += f" ({_case_label(case_id)})"
        operation_rows.append(
            [
                label,
                str(int(row["n"])),
                _fmt_ms(row["median_ms"]),
                _fmt_ms(row["p95_ms"]),
                _fmt_ms(row["mean_ms"]),
                _fmt_ms(row["min_ms"]),
                _fmt_ms(row["max_ms"]),
                _fmt_bytes(row["proof_bytes"]),
                _fmt_mb(row["peak_rss_mb_max"]),
            ]
        )

    negative_rows = []
    for record in negative:
        negative_rows.append(
            [
                record["case_id"],
                OPERATION_LABELS.get(record["operation"], record["operation"]),
                record["expected"],
                record["observed"],
                record["stage"],
                "PASS" if record["passed"] else "FAIL",
            ]
        )

    vector_rows = []
    for vector in vectors:
        metadata = vector.get("metadata", {})
        vector_rows.append(
            [
                vector["case_id"],
                "valid" if vector["expected_valid"] else "invalid",
                str(metadata.get("error_weight", "—")),
                str(metadata.get("codeword_valid", "—")),
                str(metadata.get("helper_corrupted", "—")),
                str(metadata.get("secret_correct", "—")),
                str(metadata.get("decoder_status", "—")),
                str(metadata.get("decoder_recovered_expected_codeword", "—")),
            ]
        )

    acceptance_rows = [
        [name, "PASS" if passed else "FAIL", evidence] for name, passed, evidence in acceptance
    ]

    proof_verify = summary[summary["operation"] == "proof_verify"]
    witness = summary[summary["operation"] == "witness_generate"]
    prove = summary[summary["operation"] == "proof_generate"]
    setup_rows = summary[summary["phase"] == "setup"]

    report = []
    report.append("# E7 — Groth16 benchmark for the verify-not-decode relation\n")
    report.append(f"- **Run ID:** `{run_id}`")
    report.append(f"- **Status:** `{manifest.get('status', 'unknown')}`")
    report.append(
        f"- **Measured:** {manifest.get('started_at_utc', '')} to "
        f"{manifest.get('finished_at_utc', '')}"
    )
    report.append(
        f"- **Host:** {environment.get('os', '')}; {environment.get('cpu', '')}; "
        f"{environment.get('ram_total_gb', '')} GiB RAM"
    )
    report.append(
        f"- **Toolchain:** Circom {tool_versions.get('circom', '')}, "
        f"snarkjs {tool_versions.get('snarkjs', '')}, Node {tool_versions.get('node', '')}"
    )
    report.append("")

    report.append("## 1. What was proven\n")
    report.append(
        "The prover knows a fresh 63-bit word `w'`, a valid BCH codeword `c`, "
        "helper data `P`, two 128-bit device-secret limbs `s_hi, s_lo`, and an "
        "error vector `e` such that:\n"
    )
    report.append("```text")
    report.append("e          = w' XOR P XOR c")
    report.append("H * c      = 0                      (BCH parity check)")
    report.append("wt(e)      <= t = 8")
    report.append("commitment = Poseidon(DOMAIN_COMMIT, pack(c), s_hi, s_lo)")
    report.append("helper_hash= Poseidon(DOMAIN_HELPER, pack(P))")
    report.append(
        "context_tag= Poseidon(DOMAIN_CONTEXT, commitment, helper_hash, nonce,"
    )
    report.append(
        "             session_id, resource_id, transcript_hi, transcript_lo, protocol_tag)"
    )
    report.append("```\n")
    report.append("**Public inputs (9):** " + ", ".join(
        f"`{name}`" for name in manifest.get("config_snapshot", {}).get("circuit", {}).get("public_signals", [])
    ))
    report.append("")
    report.append(
        "**Private witness:** `w_prime[63]`, `helper_data[63]`, `codeword[63]`, "
        "`secret_hi`, `secret_lo`; `e[63]` is derived in-circuit.\n"
    )
    report.append(
        "The same statement and public/private split are frozen in "
        "`docs/zkp_statement.md`.\n"
    )
    report.append(
        "The circuit verifies the code-offset relation. It does **not** execute "
        "a BCH decoder. The client decodes `z = w' XOR P` locally and supplies "
        "the resulting codeword as a private witness. Because the frozen code has "
        "minimum distance 21 and `2t = 16 < 21`, at most one codeword lies within "
        "Hamming distance `t` of the received word, so the witness codeword is "
        "unique when it exists.\n"
    )
    report.append(
        "The proof does not establish that `w'` came from a live human, that the "
        "client is honest, or that the decoder ran correctly inside the circuit. "
        "A client that retains `c` and `s` can forge future proofs.\n"
    )

    report.append("## 2. Frozen parameters and deviations\n")
    report.append(
        _table(
            ["Item", "Frozen value"],
            [
                ["BCH code", f"`[{bch.get('n')},{bch.get('k')},{bch.get('d')}]` over GF(2^6)"],
                ["Designed distance", str(bch.get("designed_distance"))],
                ["Correction radius", f"`t = {bch.get('t')}`"],
                ["Primitive polynomial", str(bch.get("primitive_polynomial"))],
                ["Generator polynomial", f"`{bch.get('generator_polynomial_bits')}` (degree 45)"],
                ["Parity-check form", str(bch.get("parity_check_matrix_shape")) + " `H = [P^T | I_45]`"],
                ["Commitment", f"`{commitment.get('construction')}`"],
                ["Helper binding", f"`{commitment.get('helper_binding')}`"],
                ["Context binding", f"`{commitment.get('context_binding')}`"],
                ["Poseidon", str(commitment.get("poseidon"))],
                ["Protocol tag", str(commitment.get("protocol_tag"))],
            ],
        )
    )
    report.append("")
    report.append(
        "**Deviation from the guide's `n = 31` suggestion.** The guide suggests "
        "starting from `[31,21,5]` or another `n = 31` code. None of the guide's "
        "`n = 31` BCH options with a useful message dimension reaches `t = 8`; the "
        "only primitive `n = 31` BCH code with designed distance 17 is the "
        "`[31,1,31]` repetition code, which leaves a one-bit message and cannot "
        "carry a 31-bit behavioural template. E7 therefore freezes the smallest "
        "primitive binary BCH code that supports `t = 8` with a non-trivial "
        "message dimension: `[63,18,21]` over GF(2^6). The generator polynomial, "
        "parity-check dimensions and row weights, and exact minimum distance 21 "
        "(by exhaustive enumeration of all `2^18` codewords) are recorded in the "
        "manifest.\n"
    )
    report.append(
        "**Deviation from the guide's baseline helper-data placement.** The guide's "
        "proposed baseline makes `P` public and `helper_hash` optional. E7 keeps "
        "`P` private and publishes `helper_hash = Poseidon(DOMAIN_HELPER, pack(P))`. "
        "This hides the helper data from the verifier while still binding it to the "
        "context tag. The trade-off is that the verifier cannot recompute `P` from "
        "the proof; it must trust the enrolled `helper_hash` value out of band.\n"
    )
    report.append(
        "**No repository implementation existed.** No BCH, fuzzy-extractor, "
        "commitment or authentication-protocol code was present in the repository, "
        "and the manuscript does not fix the `[n,k,d]` parameters or the commitment "
        "construction. The construction above is a documented E7 freeze, not a "
        "reproduction of pre-existing repository parameters.\n"
    )
    report.append(
        "**Epoch field.** The guide's proposed context includes an `epoch` field. "
        "E7 uses a 128-bit `nonce` and a 128-bit `session_id` for freshness and "
        "omits a separate `epoch` input. Adding it would change the circuit and "
        "invalidate the setup.\n"
    )

    report.append("## 3. Circuit and R1CS\n")
    report.append(
        _table(
            ["Metric", "Value"],
            [
                ["Circuit source", f"`{circuit.get('circuit_source', '')}`"],
                ["Source SHA-256", f"`{circuit.get('circuit_sha256', '')}`"],
                ["Curve", str(circuit.get("curve", ""))],
                ["Non-linear + linear constraints", str(circuit.get("constraints", ""))],
                ["Wires", str(circuit.get("wires", ""))],
                ["Public inputs", str(circuit.get("public_inputs", ""))],
                ["Private inputs", str(circuit.get("private_inputs", ""))],
                ["Labels", str(circuit.get("labels", ""))],
                ["R1CS SHA-256", f"`{circuit.get('r1cs_sha256', '')}`"],
                ["WASM SHA-256", f"`{circuit.get('wasm_sha256', '')}`"],
            ],
        )
    )
    report.append("")
    report.append(
        f"The measured constraint count is **{circuit.get('constraints', 'unknown')}**, "
        "not the manuscript's approximate 12,000. The circuit uses Circom 2.x "
        "templates for Poseidon, comparators and bit decomposition, plus generated "
        "XOR chains for the 45 BCH parity rows and the 63-bit error relation.\n"
    )

    report.append("## 4. Setup provenance and trust assumptions\n")
    report.append(
        _table(
            ["Item", "Value"],
            [
                ["Setup mode", str(setup.get("setup_mode", ""))],
                ["Powers-of-tau power", str(setup.get("ptau_power", ""))],
                ["Powers-of-tau SHA-256", f"`{setup.get('ptau_sha256', '')}`"],
                ["Phase-2 contribution", str(setup.get("setup_contribution_name", ""))],
                ["Contribution hash", f"`{setup.get('setup_contribution_hash', '')}`"],
                ["Proving key SHA-256", f"`{setup.get('zkey_sha256', '')}`"],
                ["Proving key size", _fmt_bytes(setup.get("zkey_bytes"))],
                ["Verification key SHA-256", f"`{setup.get('vk_sha256', '')}`"],
                ["Verification key size", _fmt_bytes(setup.get("vk_bytes"))],
                ["Wrong-setup vk SHA-256", f"`{setup.get('wrong_vk_sha256', '')}`"],
            ],
        )
    )
    report.append("")
    report.append(
        "The powers-of-tau file was generated locally with "
        "`snarkjs powersoftau new/contribute/prepare phase2` after the public "
        "download host returned HTTP 403. The phase-2 setup and one contribution "
        "were also run locally on one machine. This is a **research benchmark "
        "setup, not a production multi-party ceremony**: a single operator could "
        "have retained the toxic waste and could forge proofs for false "
        "statements, and the setup is circuit-specific. No ceremony transcript or "
        "independent attestation is available. Any change to the circuit, BCH "
        "matrix, Poseidon parameters, domain tags or public-input schema "
        "invalidates the proving and verification keys and requires a fresh setup. "
        "The verification key is committed; the proving key and toxic-waste "
        "material are not. Groth16 is a classical pairing-based proof system; it "
        "is **not** post-quantum secure.\n"
    )

    report.append("## 5. Measurement protocol\n")
    report.append(
        f"Witness generation used {manifest.get('iterations', {}).get('witness')} "
        f"measured repetitions after {manifest.get('config_snapshot', {}).get('experiment', {}).get('witness_warmup')} warm-ups; "
        f"proof generation used {manifest.get('iterations', {}).get('prove')} measured "
        f"repetitions after {manifest.get('config_snapshot', {}).get('experiment', {}).get('prove_warmup')} warm-ups; "
        f"verification used {manifest.get('iterations', {}).get('verify')} measured "
        f"repetitions after {manifest.get('config_snapshot', {}).get('experiment', {}).get('verify_warmup')} warm-ups. "
        "Timings are in-process snarkjs calls measured with `process.hrtime.bigint()`; "
        "they exclude Node process startup but include the file reads that the "
        "snarkjs API performs for the proving key and witness. Rows from one "
        "in-process batch share that batch's completion timestamp; `duration_ms` "
        "is the per-iteration measurement. Peak RSS is the child process lifetime "
        "peak for each batch, reported on every row of that batch; it is not a "
        "per-iteration peak. The primary valid vector is "
        "`valid_enrolled`; `valid_fresh_within_radius` exercises the exact `t = 8` "
        "boundary.\n"
    )

    report.append("## 6. Results\n")
    if not summary.empty:
        report.append(
            _table(
                [
                    "Operation",
                    "n",
                    "Median",
                    "P95",
                    "Mean",
                    "Min",
                    "Max",
                    "Proof size",
                    "Peak RSS",
                ],
                operation_rows,
            )
        )
    else:
        report.append("No measured rows were found.\n")
    report.append("")
    if not witness.empty:
        report.append(
            f"Witness generation: median {_fmt_ms(witness['median_ms'].median())}, "
            f"P95 {_fmt_ms(witness['p95_ms'].median())}."
        )
    if not prove.empty:
        report.append(
            f"Proof generation: median {_fmt_ms(prove['median_ms'].median())}, "
            f"P95 {_fmt_ms(prove['p95_ms'].median())}."
        )
    if not proof_verify.empty:
        report.append(
            f"Verification: median {_fmt_ms(proof_verify['median_ms'].median())}, "
            f"P95 {_fmt_ms(proof_verify['p95_ms'].median())}."
        )
    proof_sizes = df[df["operation"] == "proof_generate"]["proof_bytes"].dropna()
    if not proof_sizes.empty:
        report.append(
            f"Serialized Groth16 proof: {_fmt_bytes(proof_sizes.iloc[0])} "
            f"({int(proof_sizes.iloc[0])} bytes)."
        )
    report.append("")
    if figure_path is not None:
        report.append(f"![E7 latency]({_display_path(figure_path)})\n")

    report.append("## 7. Test vectors\n")
    report.append(
        _table(
            [
                "Case",
                "Expected",
                "Error weight",
                "Codeword valid",
                "Helper corrupted",
                "Secret correct",
                "Decoder status",
                "Recovered expected codeword",
            ],
            vector_rows,
        )
    )
    report.append("")
    report.append(
        "All vectors are deterministic synthetic data generated by "
        "`src/qpriv_zta/experiments/e7_vectors.py` from seed "
        f"`{manifest.get('config_snapshot', {}).get('experiment', {}).get('random_seed')}`. "
        "They are not biometric samples, device secrets or production traffic. "
        "Private witness JSON is retained only under the ignored "
        "`artifacts/e7/private/` tree and is never written to the CSV, manifest or "
        "this report.\n"
    )

    report.append("## 8. Negative tests and acceptance criteria\n")
    if negative_rows:
        report.append(
            _table(
                ["Case", "Operation", "Expected", "Observed", "Failure stage", "Result"],
                negative_rows,
            )
        )
    else:
        report.append("No negative-test rows were found.\n")
    report.append("")
    report.append(
        _table(["Acceptance criterion", "Result", "Evidence"], acceptance_rows)
    )
    report.append("")
    report.append(
        "The `valid` column in the raw CSV records whether the cryptographic "
        "object (witness, proof or verification result) was valid; it is not a "
        "test-pass flag. For invalid vectors, `valid = False` is the expected "
        "outcome. The analysis derives pass/fail from the operation and the "
        "recorded failure stage.\n"
    )

    report.append("## 9. Limitations and threats to validity\n")
    report.append(
        "- **Synthetic vectors.** The 63-bit words, helper data and device-secret "
        "limbs are deterministic synthetic values. No CMU keystroke data, real "
        "biometric material or real device secret was used. E7 measures the proof "
        "system, not recognition accuracy.\n"
        "- **No repository fidelity.** The repository contained no BCH, fuzzy "
        "extractor, commitment or protocol implementation. The frozen "
        "`[63,18,21]` code and Poseidon construction are E7 design choices, not "
        "reproductions of the manuscript's unspecified parameters.\n"
        "- **Local trusted setup.** The powers-of-tau and phase-2 contributions "
        "were generated on one machine. This is not a production ceremony and does "
        "not provide the assurance of a multi-party ceremony.\n"
        "- **Classical proof system.** Groth16 relies on pairing assumptions over "
        "BN254 and is not post-quantum secure. The surrounding protocol may use "
        "ML-KEM/ML-DSA, but the proof itself is classical.\n"
        "- **Decoder outside the circuit.** The client runs the BCH decoder. The "
        "circuit proves that the supplied codeword is valid and within the error "
        "radius; it does not prove that the decoder was executed or that the "
        "client used the canonical decoding rule. Uniqueness within `t` follows "
        "from the code distance, but a malicious client can still choose any "
        "witness satisfying the relation.\n"
        "- **No liveness or client honesty.** A replayed genuine behavioural "
        "sample, a compromised capture path or a compromised client can produce a "
        "valid proof. The proof is not a liveness attestation.\n"
        "- **Compromised client.** A client that retains `c` and `s` can generate "
        "proofs for any fresh context without a new behavioural sample. This is "
        "the device-secret boundary explored in E10, not a property E7 can remove.\n"
        "- **Verifier must pin enrolment and context values.** The proof binds the "
        "public `commitment`, `helper_hash`, `protocol_tag`, nonce, session, "
        "resource and transcript to the context tag, but it does not establish "
        "which account those values belong to or that they match the verifier's "
        "current challenge. The verifier must obtain the enrolled commitment and "
        "helper hash from an authenticated directory, check `protocol_tag`, and "
        "compare the nonce, session, resource and transcript values with its own "
        "state; otherwise a substituted tuple or a proof for another context "
        "could be accepted.\n"
        "- **Wrong-setup control is not an independent ceremony.** The negative "
        "control uses a second contribution from the same initial zkey, so it "
        "tests key separation but not a fully independent ceremony.\n"
        "- **Timing scope.** Timings exclude Node process startup and include "
        "snarkjs file I/O. They are not end-to-end network or protocol latencies. "
        "Peak RSS is a batch-level process peak, not per-iteration memory. The "
        "host is a laptop-class CPU without frequency pinning; the proof-time "
        "spread reflects thermal/frequency variation and background load, so the "
        "report gives medians and P95 rather than a best-case number.\n"
    )

    report.append("## 10. Reproducibility\n")
    report.append("```powershell")
    report.append("# 1. Compile the circuit and run the local setup + benchmarks")
    report.append(".venv\\Scripts\\python.exe scripts\\run_e7.py")
    report.append("")
    report.append("# 2. Reuse an existing setup (skip phase-2 setup)")
    report.append(".venv\\Scripts\\python.exe scripts\\run_e7.py --skip-setup")
    report.append("")
    report.append("# 3. Quick smoke run")
    report.append(".venv\\Scripts\\python.exe scripts\\run_e7.py --quick")
    report.append("")
    report.append("# 4. Regenerate only the report from the retained CSV")
    report.append(".venv\\Scripts\\python.exe scripts\\summarize_e7.py")
    report.append("```\n")
    report.append(
        f"The raw measurements are in `{_display_path(raw_path)}`; the processed "
        f"summary is in `{_display_path(summary_path)}`; the run manifest is in "
        f"`{_display_path(manifest_path)}`. Public proof evidence is in "
        "`results/raw/E7_proofs/`, and the frozen statement is in "
        "`docs/zkp_statement.md`.\n"
    )

    report_path = Path(report_path)
    ensure_directory(report_path.parent)
    report_path.write_text("\n".join(report) + "\n", encoding="utf-8")
    return {
        "run_id": run_id,
        "summary_csv": str(summary_path),
        "figure": str(figure_path) if figure_path else "",
        "report": str(report_path),
        "acceptance": [
            {"criterion": name, "passed": passed, "evidence": evidence}
            for name, passed, evidence in acceptance
        ],
    }
