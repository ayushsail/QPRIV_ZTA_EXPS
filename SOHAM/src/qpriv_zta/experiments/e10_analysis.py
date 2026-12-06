"""Summary, figure and report generation for E10 database-compromise measurements."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Iterable, Sequence

import pandas as pd

from qpriv_zta.experiments.e6_schema import _csv_value  # noqa: PLC0212 (internal helper)

RESULTS_FIELDS = [
    "run_id",
    "scenario",
    "scenario_name",
    "accounts",
    "accounts_with_oracle",
    "accounts_codeword_recovered",
    "accounts_commitment_verified",
    "accounts_template_recovered",
    "accounts_impersonation_success",
    "guessing_budget",
    "total_guesses_tested",
    "commitment_verification_success_rate",
    "template_recovery_success_rate",
    "impersonation_success_rate",
    "key_limitation",
]


def load_rows(path: Path, run_id: str | None = None) -> pd.DataFrame:
    """Load E10 raw results, optionally filtering to one run."""
    frame = pd.read_csv(path, dtype=str, keep_default_na=False, na_values=[""])
    if run_id is not None:
        frame = frame[frame["run_id"] == run_id].copy()
    return frame


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"true", "1", "yes", "y"}


def _to_float(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return number


def compute_summary(frame: pd.DataFrame) -> list[dict[str, Any]]:
    """Aggregate one summary row per attack scenario."""
    summaries: list[dict[str, Any]] = []
    for scenario, group in frame.groupby("scenario", sort=False):
        group = group.copy()
        accounts = len(group)
        accounts_with_oracle = int(group["commitment_verification_oracle"].map(_to_bool).sum())
        accounts_codeword_recovered = int(group["codeword_recovered"].map(_to_bool).sum())
        accounts_commitment_verified = int(
            group["commitment_verification_success"].map(_to_bool).sum()
        )
        accounts_template_recovered = int(group["template_recovery_success"].map(_to_bool).sum())
        accounts_impersonation_success = int(
            group["impersonation_success"].map(_to_bool).sum()
        )
        guessing_budget = int(group["guessing_budget"].iloc[0])
        total_guesses_tested = int(group["guesses_tested"].map(int).sum())

        def rate(count: int) -> float:
            return count / accounts if accounts else 0.0

        summaries.append(
            {
                "run_id": str(group["run_id"].iloc[0]) if "run_id" in group else "",
                "scenario": str(scenario),
                "scenario_name": str(group["scenario_name"].iloc[0]),
                "accounts": accounts,
                "accounts_with_oracle": accounts_with_oracle,
                "accounts_codeword_recovered": accounts_codeword_recovered,
                "accounts_commitment_verified": accounts_commitment_verified,
                "accounts_template_recovered": accounts_template_recovered,
                "accounts_impersonation_success": accounts_impersonation_success,
                "guessing_budget": guessing_budget,
                "total_guesses_tested": total_guesses_tested,
                "commitment_verification_success_rate": rate(accounts_commitment_verified),
                "template_recovery_success_rate": rate(accounts_template_recovered),
                "impersonation_success_rate": rate(accounts_impersonation_success),
                "key_limitation": str(group["limitation"].iloc[0]),
            }
        )
    return summaries


def write_summary(
    frame: pd.DataFrame,
    summary_path: Path,
    *,
    config: dict[str, Any] | None = None,
) -> pd.DataFrame:
    """Write the per-scenario summary CSV and return the summary frame."""
    summary_rows = compute_summary(frame)
    summary = pd.DataFrame(summary_rows)
    summary_path = Path(summary_path)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    if summary.empty:
        summary.to_csv(summary_path, index=False)
        return summary
    summary.to_csv(summary_path, index=False)
    return summary


def _percent(value: float | None) -> str:
    number = _to_float(value)
    if number is None:
        return "—"
    return f"{number * 100:.1f}%"


def _rate(count: int, total: int) -> str:
    if total == 0:
        return "—"
    return f"{count}/{total} ({count / total * 100:.1f}%)"


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    widths = [len(str(h)) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))

    def pad(row: Sequence[Any]) -> str:
        return " | ".join(str(cell).ljust(widths[index]) for index, cell in enumerate(row))

    separator = "-+-".join("-" * width for width in widths)
    lines = [pad(headers), separator] + [pad(row) for row in rows]
    return "\n".join(lines)


def _figure(summary: pd.DataFrame, figure_path: Path) -> Path | None:
    """Draw a scenario-comparison bar chart of attack success by capability."""
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return None

    metrics = [
        ("commitment_verification_success_rate", "Commitment verification"),
        ("template_recovery_success_rate", "Template (codeword) recovery"),
        ("impersonation_success_rate", "Impersonation"),
    ]
    labels = [str(name) for _, name in metrics]
    x = range(len(summary))
    width = 0.25

    fig, axes = plt.subplots(1, 3, figsize=(12, 4), sharey=True)
    for axis, (column, _label) in zip(axes, metrics):
        values = [
            float(_to_float(v)) if _to_float(v) is not None else 0.0
            for v in summary[column]
        ]
        axis.bar(range(len(summary)), [v * 100 for v in values], width, color="#4c72b0")
        axis.set_title(_label, fontsize=10)
        axis.set_xticks(range(len(summary)))
        axis.set_xticklabels(
            [str(s).replace("_", "\n") for s in summary["scenario"]],
            rotation=0,
            fontsize=8,
        )
        axis.set_ylim(0, 105)
        axis.set_ylabel("Success rate (%)" if axis is axes[0] else "")
        axis.grid(axis="y", alpha=0.3)

    fig.suptitle(
        "E10 database compromise: attack success by scenario",
        fontsize=12,
        fontweight="bold",
    )
    fig.tight_layout(rect=[0, 0.03, 1, 0.92])
    figure_path = Path(figure_path)
    figure_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(figure_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return figure_path


def generate_report(
    *,
    rows: Iterable[dict[str, Any]],
    summary: pd.DataFrame,
    config: dict[str, Any] | None,
    run_id: str,
    database_dump_sha256: str,
    database_dump_path: Path,
    csv_path: Path,
    figure_path: Path,
    report_path: Path,
    repo_root: Path,
) -> None:
    """Write the human-readable E10_REPORT.md."""
    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    lines: list[str] = []
    lines.append("# E10 — Database compromise evaluation for QPriv-ZTA")
    lines.append("")
    lines.append(f"- **Run ID:** `{run_id}`")
    lines.append(f"- **Database dump SHA-256:** `{database_dump_sha256}`")
    lines.append(f"- **Database dump:** `{database_dump_path}`")
    lines.append(f"- **Results CSV:** `{csv_path}`")
    lines.append("")

    lines.append("## 1. Executive summary")
    lines.append("")
    lines.append(
        "E10 evaluates what an attacker who compromises the QPriv-ZTA authentication "
        "server's database can infer or recover about enrolled accounts. Three "
        "attacker scenarios are measured: database only, database plus the "
        "device-held test secret ``s``, and database plus public protocol "
        "artifacts (ML-DSA public key, KEM metadata, ZKP verification key, "
        "public circuit)."
    )
    lines.append("")
    lines.append(
        "The central finding is that **the device secret is the critical missing "
        "piece**. Without ``s``, a database-only attacker cannot verify any codeword "
        "guess against the stored commitment ``C = Poseidon(c || s)``: Poseidon "
        "preimage resistance provides no verification oracle. With ``s``, an offline "
        "brute-force over the 2^18 BCH(63,18,21) codewords recovers the enrolled "
        "codeword (breaking the commitment), but full impersonation still requires "
        "the enrolled helper data ``P``, which is client-side only and independently "
        "protected by ``helper_hash = Poseidon(P)``. Public protocol artifacts alone "
        "enable neither recovery nor forgery."
    )
    lines.append("")

    lines.append("## 2. Scope and trust model")
    lines.append("")
    lines.append(
        "E10 uses only synthetic test accounts and test secrets created with the real "
        "project implementation (``qpriv_zta.behaviour.fuzzy.enroll`` and the frozen "
        "E7 commitment construction). No real user credentials, raw biometric records, "
        "or production databases are used. Device secrets and private keys never appear "
        "in the results tree."
    )
    lines.append("")
    lines.append(
        "The server-side storage model, frozen by E7/E9, stores only public values: "
        "commitment ``C``, helper hash ``Hp``, quantizer metadata, public parameters "
        "and the account pseudonym. The device secret ``s``, helper data ``P``, "
        "codeword ``c`` and raw behavioural samples are never stored on the server."
    )
    lines.append("")

    lines.append("## 3. Attacker scenarios")
    lines.append("")
    lines.append("| Scenario | Attacker knowledge | Device secret | Public artifacts |")
    lines.append("|---|---|---|---|")
    for _, row in summary.iterrows():
        has_secret = "Yes" if "device_secret" in str(row.get("key_limitation", "")) else "—"
        lines.append(
            f"| {row['scenario']} | {row['scenario_name']} | {has_secret} | {has_secret} |"
        )
    lines.append("")

    lines.append("### Scenario 1 — Database only")
    lines.append("")
    lines.append(
        "The attacker receives the server record: commitment ``C``, helper hash "
        "``Hp``, quantizer metadata, public parameters and the account pseudonym. "
        "The attacker does **not** receive the device secret ``s``, raw behavioural "
        "samples, helper data, codeword or client private keys."
    )
    lines.append("")
    lines.append(
        "Because ``C = Poseidon(c || s)``, verifying a codeword guess requires ``s``. "
        "Without it there is no verification oracle, and Poseidon preimage resistance "
        "prevents recovering ``c`` or ``P`` from ``C`` or ``Hp``. Guessing success is "
        "therefore zero and cannot be measured against an oracle."
    )
    lines.append("")

    lines.append("### Scenario 2 — Database + device secret")
    lines.append("")
    lines.append(
        "The attacker receives the complete server record **plus** the device-held "
        "test secret ``s`` (two 128-bit limbs). This is the only scenario with a "
        "verification oracle: for each of the 2^18 BCH(63,18,21) codewords ``c'``, "
        "the attacker computes ``Poseidon(c' || s)`` and compares it to the stored "
        "``C``. A match recovers the enrolled codeword."
    )
    lines.append("")
    lines.append(
        "Codeword recovery **does** break the commitment, but it is **not** sufficient "
        "for impersonation. A valid Groth16 proof witness additionally requires the "
        "enrolled helper data ``P`` (63 bits) such that ``Poseidon(P) == Hp``. ``P`` "
        "is client-side only and is not derivable from ``Hp`` (preimage resistance), "
        "so full impersonation is not possible from a database compromise alone."
    )
    lines.append("")

    lines.append("### Scenario 3 — Database + public protocol artifacts")
    lines.append("")
    lines.append(
        "The attacker receives the database plus the ML-DSA public key, KEM metadata, "
        "ZKP verification key and public circuit. Public verification data is **not** "
        "secret and is never assumed to be. None of these artifacts reveal ``s`` or "
        "``P``, so this scenario behaves identically to Scenario 1: no verification "
        "oracle, no recovery, no forgery."
    )
    lines.append("")

    lines.append("## 4. Stage-wise / per-scenario results")
    lines.append("")
    lines.append("| Scenario | Accounts | With oracle | Codeword recovered | Commitment verified | Template recovered | Impersonation | Guesses tested |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for _, row in summary.iterrows():
        lines.append(
            "| "
            f"{row['scenario']} | "
            f"{row['accounts']} | "
            f"{row['accounts_with_oracle']} | "
            f"{row['accounts_codeword_recovered']} | "
            f"{row['accounts_commitment_verified']} | "
            f"{row['accounts_template_recovered']} | "
            f"{row['accounts_impersonation_success']} | "
            f"{row['total_guesses_tested']} |"
        )
    lines.append("")
    lines.append(
        "Rates are computed over the synthetic test accounts in the run. A commitment "
        "verification success of 100% means the verification oracle works (every "
        "submitted guess can be confirmed), not that every guess is correct."
    )
    lines.append("")

    lines.append("## 5. Measurements by scenario")
    lines.append("")
    lines.append("| Metric | Database only | Database + device secret | Database + public artifacts |")
    lines.append("|---|---|---|---|")
    metric_rows = [
        ("Verification oracle available", "accounts_with_oracle"),
        ("Codeword recovered (template)", "accounts_codeword_recovered"),
        ("Commitment verification success", "accounts_commitment_verified"),
        ("Template recovery success", "accounts_template_recovered"),
        ("Impersonation success", "accounts_impersonation_success"),
    ]
    scenario_order = ["database_only", "database_plus_device_secret", "database_plus_public_artifacts"]
    for label, column in metric_rows:
        cells = []
        for scenario in scenario_order:
            match = summary[summary["scenario"] == scenario]
            if match.empty:
                cells.append("—")
            else:
                row = match.iloc[0]
                count = int(row[column])
                total = int(row["accounts"])
                cells.append(_rate(count, total))
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    lines.append("")

    lines.append("## 6. Limitations")
    lines.append("")
    for _, row in summary.iterrows():
        lines.append(f"- **{row['scenario_name']} ({row['scenario']}):** {row['key_limitation']}")
    lines.append("")
    lines.append(
        "- Only synthetic test accounts are used; results do not estimate a production "
        "false-accept or compromise rate."
    )
    lines.append(
        "- The full 2^18 codeword brute-force was executed for one representative "
        "account to demonstrate recovery; other accounts confirm the verification "
        "oracle with a single hash. The attack is offline and parallelizable."
    )
    lines.append(
        "- Full impersonation would additionally require the client-side helper data "
        "``P`` (a client-device compromise), which is outside the database-compromise "
        "threat model."
    )
    lines.append("")

    lines.append("## 7. Reproducibility")
    lines.append("")
    lines.append("```powershell")
    lines.append("$env:PYTHONPATH='src'")
    lines.append(".venv\\Scripts\\python.exe scripts\\run_e10.py --config configs\\e10_config.yaml")
    lines.append(".venv\\Scripts\\python.exe scripts\\summarize_e10.py --config configs\\e10_config.yaml")
    lines.append("```")
    lines.append("")

    lines.append("## 8. Conclusion")
    lines.append("")
    lines.append(
        "E10 shows that database compromise of the QPriv-ZTA server does **not**, by "
        "itself, compromise enrolled accounts. Without the device secret ``s``, the "
        "commitment ``C = Poseidon(c || s)`` has no verification oracle and the "
        "helper hash ``Hp = Poseidon(P)`` is one-way, so neither codeword recovery "
        "nor impersonation is possible. Public protocol artifacts add no capability. "
        "With ``s``, the codeword (and hence the commitment) is recoverable offline, "
        "but impersonation still requires the client-side helper data ``P``. The "
        "device secret and helper data must therefore both be protected; losing "
        "either alone is insufficient for full account compromise, while losing both "
        "(a client-device compromise) is."
    )
    lines.append("")

    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
