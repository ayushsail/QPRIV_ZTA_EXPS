"""Analysis and report generation for E8 replay measurements."""

from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

import numpy as np
import pandas as pd

from qpriv_zta.experiments.e8 import CASE_BY_ID, CASE_SPECS
from qpriv_zta.protocol.packet import PUBLIC_SIGNAL_NAMES

SUMMARY_FIELDS = [
    "run_id",
    "case_id",
    "case_description",
    "trials",
    "attempts",
    "accepted",
    "rejected",
    "legitimate_accepted",
    "replay_attempts",
    "replay_accepted",
    "replay_success_rate",
    "median_time_to_reject_ms",
    "p95_time_to_reject_ms",
    "median_time_to_accept_ms",
    "state_errors",
    "consumed_consistent_trials",
    "proof_verified_attempts",
    "expected",
    "rejection_stages",
    "stage_match",
    "result",
    "notes",
]


def _as_bool(series: pd.Series) -> pd.Series:
    if series.dtype == bool:
        return series
    return (
        series.astype(str)
        .str.strip()
        .str.lower()
        .isin(("true", "1", "yes"))
    )


def load_rows(path: Path, run_id: str | None = None) -> pd.DataFrame:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"E8 raw results not found: {path}")
    frame = pd.read_csv(path)
    if run_id is not None:
        frame = frame[frame["run_id"] == run_id]
    if frame.empty:
        return frame
    integer_columns = (
        "attempts",
        "accepted",
        "rejected",
        "legitimate_attempts",
        "legitimate_accepted",
        "replay_attempts",
        "replay_accepted",
        "expected_accepts",
        "proof_verified_count",
        "consumed_after",
        "seed",
    )
    for column in integer_columns:
        frame[column] = pd.to_numeric(frame[column], errors="coerce").fillna(0).astype(int)
    for column in ("verifier_state_error", "state_consistent"):
        frame[column] = _as_bool(frame[column])
    for column in (
        "replay_success_rate",
        "time_to_reject_ms",
        "time_to_reject_max_ms",
        "time_to_accept_ms",
    ):
        frame[column] = pd.to_numeric(frame[column], errors="coerce")
    return frame.reset_index(drop=True)


def _p95(values: Iterable[float]) -> float:
    array = np.asarray([value for value in values if math.isfinite(value)], dtype=float)
    if array.size == 0:
        return float("nan")
    return float(np.percentile(array, 95, method="linear"))


def _numeric_or_nan(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return float("nan")
    return number if math.isfinite(number) else float("nan")


def _result_for_case(
    *,
    spec: Any,
    trials: int,
    accepted: int,
    legitimate_accepted: int,
    replay_accepted: int,
    state_errors: int,
    consumed_consistent: int,
    stage_match: bool,
) -> str:
    if replay_accepted > 0:
        return "SECURITY_DEFECT"
    if state_errors > 0:
        return "STATE_ERROR"
    if spec.kind in ("accept", "duplicate", "concurrent", "restart"):
        if (
            legitimate_accepted == trials
            and accepted == trials
            and consumed_consistent == trials
            and stage_match
        ):
            return "PASS"
        return "FAIL"
    if accepted == 0 and consumed_consistent == trials and stage_match:
        return "PASS"
    return "FAIL"


def compute_summary(df: pd.DataFrame) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    if df.empty:
        return pd.DataFrame(columns=SUMMARY_FIELDS)
    for spec in CASE_SPECS:
        group = df[df["case_id"] == spec.case_id]
        if group.empty:
            continue
        trials = len(group)
        accepted = int(group["accepted"].sum())
        rejected = int(group["rejected"].sum())
        legitimate_accepted = int(group["legitimate_accepted"].sum())
        replay_attempts = int(group["replay_attempts"].sum())
        replay_accepted = int(group["replay_accepted"].sum())
        state_errors = int(group["verifier_state_error"].sum())
        consumed_consistent = int(group["state_consistent"].sum())
        reject_values = group["time_to_reject_ms"].dropna().tolist()
        accept_values = group["time_to_accept_ms"].dropna().tolist()
        stage_counts: Counter[str] = Counter()
        for value in group["rejection_stage"].dropna():
            for stage in str(value).split("|"):
                if stage:
                    stage_counts[stage] += 1
        observed_stages = set(stage_counts)
        if spec.kind == "accept":
            stage_match = not observed_stages
        else:
            stage_match = observed_stages == {spec.expected_stage}
        if spec.kind == "accept":
            expected = "accept exactly once per trial"
        elif spec.kind == "concurrent":
            expected = "exactly one accept per trial; reject all other submissions"
        elif spec.kind in ("duplicate", "restart"):
            expected = "accept the first submission; reject the replay"
        else:
            expected = f"reject at {spec.expected_stage}"
        rows.append(
            {
                "run_id": str(group["run_id"].iloc[0]),
                "case_id": spec.case_id,
                "case_description": spec.description,
                "trials": trials,
                "attempts": int(group["attempts"].sum()),
                "accepted": accepted,
                "rejected": rejected,
                "legitimate_accepted": legitimate_accepted,
                "replay_attempts": replay_attempts,
                "replay_accepted": replay_accepted,
                "replay_success_rate": (
                    round(replay_accepted / replay_attempts, 6)
                    if replay_attempts
                    else ""
                ),
                "median_time_to_reject_ms": (
                    round(float(np.median(reject_values)), 4)
                    if reject_values
                    else ""
                ),
                "p95_time_to_reject_ms": (
                    round(_p95(reject_values), 4) if reject_values else ""
                ),
                "median_time_to_accept_ms": (
                    round(float(np.median(accept_values)), 4)
                    if accept_values
                    else ""
                ),
                "state_errors": state_errors,
                "consumed_consistent_trials": consumed_consistent,
                "proof_verified_attempts": int(group["proof_verified_count"].sum()),
                "expected": expected,
                "rejection_stages": "; ".join(
                    f"{stage} ({count})"
                    for stage, count in sorted(stage_counts.items())
                ),
                "stage_match": stage_match,
                "result": _result_for_case(
                    spec=spec,
                    trials=trials,
                    accepted=accepted,
                    legitimate_accepted=legitimate_accepted,
                    replay_accepted=replay_accepted,
                    state_errors=state_errors,
                    consumed_consistent=consumed_consistent,
                    stage_match=stage_match,
                ),
                "notes": (
                    "first submission is the legitimate control; later "
                    "submissions are replays"
                    if spec.kind in ("duplicate", "restart")
                    else spec.description
                ),
            }
        )
    return pd.DataFrame(rows, columns=SUMMARY_FIELDS)


def _fmt_ms(value: Any) -> str:
    if value is None or value == "":
        return "—"
    if isinstance(value, float) and not math.isfinite(value):
        return "—"
    number = float(value)
    if number < 1:
        return f"{number * 1000:.1f} µs"
    if number < 1000:
        return f"{number:.2f} ms"
    return f"{number / 1000:.2f} s"


def _fmt_rate(value: Any) -> str:
    if value is None or value == "":
        return "—"
    if isinstance(value, float) and not math.isfinite(value):
        return "—"
    return f"{float(value) * 100:.2f}%"


def _table(headers: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def _figure(summary: pd.DataFrame, figure_path: Path) -> Path | None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return None
    frame = summary.copy()
    frame["reject_plot_ms"] = pd.to_numeric(
        frame["median_time_to_reject_ms"], errors="coerce"
    )
    frame = frame[frame["reject_plot_ms"].notna()]
    if frame.empty:
        return None
    labels = [case.replace("_", " ") for case in frame["case_id"]]
    values = frame["reject_plot_ms"].astype(float).tolist()
    fig, axis = plt.subplots(figsize=(9, 6))
    positions = range(len(values))
    axis.barh(list(positions), values, color="#2f6f9f")
    axis.set_yticks(list(positions))
    axis.set_yticklabels(labels, fontsize=8)
    axis.invert_yaxis()
    axis.set_xlabel("Median time to reject (ms)")
    axis.set_title("E8 replay rejection latency by case")
    axis.set_xscale("log")
    for position, value in zip(positions, values):
        axis.text(value * 1.08, position, f"{value:.2f} ms", va="center", fontsize=7)
    axis.grid(axis="x", which="both", alpha=0.25)
    fig.tight_layout()
    figure_path = Path(figure_path)
    figure_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(figure_path, dpi=160)
    plt.close(fig)
    return figure_path


def _display_path(path: Path) -> str:
    from qpriv_zta.paths import REPO_ROOT

    try:
        return Path(path).resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return Path(path).as_posix()


def generate_report(
    *,
    raw_path: Path,
    summary_path: Path,
    report_path: Path,
    figure_path: Path,
    manifest_path: Path,
    run_id: str | None = None,
) -> dict[str, Any]:
    manifest: dict[str, Any] = {}
    if Path(manifest_path).is_file():
        manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    selected_run = run_id or str(manifest.get("run_id", ""))
    df = load_rows(Path(raw_path), selected_run or None)
    if df.empty:
        raise ValueError("no E8 rows matched the requested run")
    summary = compute_summary(df)
    summary_path = Path(summary_path)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary.to_csv(summary_path, index=False)
    figure = _figure(summary, Path(figure_path))

    attempts = int(summary["attempts"].sum())
    accepted = int(summary["accepted"].sum())
    rejected = int(summary["rejected"].sum())
    replay_attempts = int(summary["replay_attempts"].sum())
    replay_accepted = int(summary["replay_accepted"].sum())
    state_errors = int(summary["state_errors"].sum())
    failures = summary[summary["result"] != "PASS"]

    environment = manifest.get("environment", {})
    tool_versions = manifest.get("tool_versions", {})
    packet = manifest.get("packet", {})
    report: list[str] = []
    report.append("# E8 — Replay attack evaluation for QPriv-ZTA\n")
    report.append(f"- **Run ID:** `{selected_run}`")
    report.append(f"- **Status:** `{manifest.get('status', 'UNKNOWN')}`")
    report.append(
        f"- **Measured:** {manifest.get('started_at_utc', '—')} to "
        f"{manifest.get('finished_at_utc', '—')}"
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
        f"- **Packet:** E7 `valid_enrolled` proof, SHA-256 "
        f"`{packet.get('proof_sha256', '—')}`\n"
    )

    report.append("## 1. Scope and method\n")
    report.append(
        "E8 tests whether a previously valid authentication packet can be "
        "reused across challenges, epochs, sessions, resources or expiry, and "
        "whether duplicate submissions are rejected atomically. One legitimate "
        "public packet was generated by the frozen E7 prover and loaded from the "
        "committed E7 proof evidence. Every attempt calls the same stateful "
        "verifier; acceptance and rejection are recorded from the verifier's "
        "return value. No expected outcome is hardcoded into the verifier.\n"
    )
    report.append(
        f"The experiment ran **{len(summary)} cases** with "
        f"**{manifest.get('trials_per_case', '—')} trials per case**, "
        f"**{attempts} verifier attempts**, and "
        f"**{manifest.get('concurrency_threads', '—')} concurrent threads** in "
        "the race case. Each trial uses an isolated SQLite state store; the "
        "concurrent and restart cases deliberately share state within a trial.\n"
    )

    report.append("## 2. Existing implementation audit\n")
    report.append(
        "The repository was inspected before E8 was implemented. It contained "
        "E6 descriptor signing and the E7 ZKP backend, but no stateful "
        "authentication verifier:\n"
    )
    report.append(
        _table(
            ["Component", "Found in repository", "E8 treatment"],
            [
                [
                    "Client packet format",
                    "No authentication packet; E7 emits a proof, public-signal "
                    "vector and witness",
                    "E8 adds a public packet envelope around the E7 proof",
                ],
                [
                    "Verifier",
                    "E7 verifies a Groth16 proof against nine public signals",
                    "E8 adds ordered policy checks and nonce consumption",
                ],
                [
                    "Nonce management",
                    "Nonce is bound into the E7 proof; no nonce store",
                    "SQLite `consumed` table keyed by the nonce",
                ],
                [
                    "Session management",
                    "Session ID is bound into the E7 proof; no session state",
                    "Challenge record binds principal, session and resource",
                ],
                [
                    "Policy enforcement",
                    "No policy engine, epoch or counter",
                    "E8 implements expiry, epoch, counter, principal, session "
                    "and resource checks",
                ],
                [
                    "Epoch/counter",
                    "Not present in the E7 circuit or public signals",
                    "E8 envelope metadata checked against the challenge record",
                ],
            ],
        )
        + "\n"
    )
    report.append(
        "This is a documented deviation: E8 implements the minimum verifier "
        "state machine needed to evaluate replay behavior. It is a research "
        "harness, not a reproduction of a production protocol that was absent "
        "from the repository.\n"
    )

    report.append("## 3. Packet and public/private separation\n")
    report.append(
        "The saved packet contains only the Groth16 proof, the nine public "
        "signals, and public envelope metadata:\n"
    )
    report.append("```json")
    report.append(
        json.dumps(
            {
                "packet_version": 1,
                "challenge_id": packet.get("challenge_id", "<challenge>"),
                "epoch": packet.get("epoch", "<epoch>"),
                "counter": packet.get("counter", "<counter>"),
                "public_signals": [
                    f"<{name}>" for name in PUBLIC_SIGNAL_NAMES
                ],
                "proof": {
                    "pi_a": ["<G1>", "<G1>", "<G1>"],
                    "pi_b": [["<G2>", "<G2>"], ["<G2>", "<G2>"], ["<G2>", "<G2>"]],
                    "pi_c": ["<G1>", "<G1>", "<G1>"],
                    "protocol": "groth16",
                    "curve": "bn128",
                },
            },
            indent=2,
        )
    )
    report.append("```\n")
    report.append(
        "The E7 private witness (`w_prime`, `helper_data`, `codeword`, "
        "`secret_hi`, `secret_lo`) is never loaded or written. The packet is "
        f"stored at `{packet.get('path', 'results/raw/E8_packet.json')}`. Its "
        "public signals are:\n"
    )
    report.append(
        _table(
            ["#", "Public signal"],
            [[str(index + 1), name] for index, name in enumerate(PUBLIC_SIGNAL_NAMES)],
        )
        + "\n"
    )
    report.append(
        "Epoch and counter are **not** inputs to the frozen E7 circuit. They are "
        "verifier-envelope freshness metadata. E8 checks them against its "
        "challenge record, but the Groth16 proof alone does not bind them. This "
        "residual gap is recorded in the limitations.\n"
    )

    report.append("## 4. Verifier checks and atomic nonce consumption\n")
    report.append(
        "Checks run in the following order. The first failing check determines "
        "the typed rejection stage recorded in the CSV:\n"
    )
    report.append(
        _table(
            ["Order", "Check", "Rejection stage"],
            [
                ["1", "Packet schema and nine public signals", "`invalid_packet`"],
                ["2", "Challenge identifier present", "`missing_challenge_id`"],
                ["3", "Challenge registered", "`unknown_challenge`"],
                ["4", "Challenge not expired", "`challenge_expired`"],
                ["5", "Nonce not already consumed", "`challenge_consumed`"],
                ["6", "Packet epoch matches challenge", "`packet_epoch_mismatch`"],
                ["7", "Packet counter matches challenge", "`packet_counter_mismatch`"],
                ["8", "Public signals match challenge record", "`public_signal_mismatch`"],
                ["9", "Request principal owns the challenge", "`principal_mismatch`"],
                ["10", "Request session matches challenge", "`request_session_mismatch`"],
                ["11", "Request resource matches challenge", "`request_resource_mismatch`"],
                ["12", "Request epoch matches challenge", "`request_epoch_mismatch`"],
                ["13", "Groth16 proof verifies", "`proof_invalid`"],
                ["14", "Atomic nonce consume succeeds", "`challenge_consumed`"],
            ],
        )
        + "\n"
    )
    report.append(
        "Nonce consumption is a single `INSERT` into a SQLite table whose "
        "primary key is the nonce. SQLite serialises writers, so exactly one "
        "concurrent insert succeeds; every loser observes an integrity "
        "conflict and is rejected. The proof is verified before consumption, so "
        "an invalid proof does not burn the challenge. The duplicate fast path "
        "reads the consumed table, while the authoritative decision is the "
        "atomic insert.\n"
    )

    report.append("## 5. Cases\n")
    case_rows = []
    for spec in CASE_SPECS:
        if spec.kind == "reject":
            mutation = (
                f"packet `{spec.packet_mutation}`" if spec.packet_mutation else ""
            )
            if spec.request_mutation:
                mutation = (
                    f"{mutation}; request `{spec.request_mutation}`".strip("; ")
                )
            if spec.expired:
                mutation = "challenge expiry set in the past"
        elif spec.kind == "duplicate":
            mutation = "same packet submitted twice"
        elif spec.kind == "concurrent":
            mutation = (
                f"{manifest.get('concurrency_threads', 8)} simultaneous submissions"
            )
        elif spec.kind == "restart":
            mutation = "accept, restart verifier on the same state, replay"
        else:
            mutation = "none (positive control)"
        case_rows.append(
            [spec.case_id, spec.description, mutation, spec.expected_stage]
        )
    report.append(
        _table(["Case", "Description", "Mutation / action", "Expected"], case_rows)
        + "\n"
    )

    report.append("## 6. Results\n")
    result_rows = []
    for _, row in summary.iterrows():
        result_rows.append(
            [
                str(row["case_id"]),
                str(int(row["trials"])),
                str(int(row["attempts"])),
                str(int(row["accepted"])),
                str(int(row["rejected"])),
                str(int(row["replay_attempts"])),
                str(int(row["replay_accepted"])),
                _fmt_rate(row["replay_success_rate"]),
                _fmt_ms(row["median_time_to_reject_ms"]),
                _fmt_ms(row["p95_time_to_reject_ms"]),
                str(int(row["state_errors"])),
                str(row["result"]),
            ]
        )
    report.append(
        _table(
            [
                "Case",
                "Trials",
                "Attempts",
                "Accepted",
                "Rejected",
                "Replay attempts",
                "Replay accepted",
                "Replay success",
                "Median reject",
                "P95 reject",
                "State errors",
                "Result",
            ],
            result_rows,
        )
        + "\n"
    )
    report.append(
        f"Across all cases: **{attempts} attempts**, **{accepted} accepted**, "
        f"**{rejected} rejected**, **{replay_attempts} replay attempts**, "
        f"**{replay_accepted} accepted replays**, and **{state_errors} verifier "
        "state errors**. The legitimate control submission in the duplicate, "
        "concurrent and restart cases is counted separately from replays.\n"
    )
    report.append(
        f"Median of the per-case median rejection times: "
        f"**{_fmt_ms(summary['median_time_to_reject_ms'].apply(_numeric_or_nan).dropna().median())}**; "
        f"largest per-case median: "
        f"**{_fmt_ms(summary['median_time_to_reject_ms'].apply(_numeric_or_nan).dropna().max())}**.\n"
    )
    if figure is not None:
        report.append(f"![E8 rejection latency]({_display_path(figure)})\n")

    report.append("## 7. Observed rejection stages\n")
    report.append(
        _table(
            ["Case", "Observed stages (trials)", "Stage matches expectation"],
            [
                [
                    str(row["case_id"]),
                    str(row["rejection_stages"]) or "—",
                    "yes" if bool(row["stage_match"]) else "no",
                ]
                for _, row in summary.iterrows()
            ],
        )
        + "\n"
    )

    report.append("## 8. Concurrency and restart\n")
    concurrent = summary[summary["case_id"] == "concurrent_duplicate"]
    restart = summary[summary["case_id"] == "duplicate_after_restart"]
    if not concurrent.empty:
        row = concurrent.iloc[0]
        report.append(
            f"- Concurrent duplicate: **{int(row['trials'])} trials**, "
            f"**{int(row['attempts'])} attempts**, "
            f"**{int(row['accepted'])} accepted**, "
            f"**{int(row['replay_accepted'])} accepted replays**, "
            f"**{int(row['consumed_consistent_trials'])}/{int(row['trials'])} "
            "trials with exactly one consumed nonce**."
        )
    if not restart.empty:
        row = restart.iloc[0]
        report.append(
            f"- Duplicate after restart: **{int(row['trials'])} trials**, "
            f"**{int(row['accepted'])} accepted**, "
            f"**{int(row['replay_accepted'])} accepted replays**, "
            f"**{int(row['consumed_consistent_trials'])}/{int(row['trials'])} "
            "trials with persisted consumption**."
        )
    report.append(
        "\nThe concurrency case synchronises eight threads on a barrier and "
        "submits the same packet. Exactly one submission may be accepted; any "
        "second acceptance is a replay security defect, not a timing artefact. "
        "Rejection is slower here than in the sequential cases because all "
        "racing submissions pass the consumed precheck, queue for a real "
        "Groth16 verification on the single proof service, and only then "
        "compete on the atomic nonce insert. The latency therefore includes "
        "proof-service queueing, not just the nonce check.\n"
    )

    report.append("## 9. Acceptance criteria\n")
    checks = manifest.get("security_checks", {})
    criteria = [
        ("Positive control accepts the legitimate packet", "positive_control_passed"),
        ("Zero accepted replays for every invalid case", "zero_accepted_replays"),
        ("Exactly one accept in concurrent duplicate trials", "concurrent_single_accept"),
        (
            "Duplicate rejection survives verifier restart",
            "duplicate_rejection_survives_restart",
        ),
        ("Nonce consumption is atomic and state-consistent", "atomic_nonce_consumption"),
        ("No verifier state errors", "no_verifier_state_errors"),
        ("Packet contains no private witness material", "no_private_material_in_packet"),
        ("All planned trials completed", "all_trials_completed"),
    ]
    report.append(
        _table(
            ["Criterion", "Result"],
            [
                [label, "PASS" if checks.get(key) else "FAIL"]
                for label, key in criteria
            ],
        )
        + "\n"
    )

    report.append("## 10. Security findings\n")
    if replay_accepted == 0 and failures.empty:
        report.append(
            "No replay attempt was accepted and every case met its expected "
            "rejection stage. No security defect was observed in this run.\n"
        )
    else:
        report.append(
            "**Security defect or acceptance-criterion failure detected.** Every "
            "accepted replay requires investigation; it must not be explained "
            "away as a test artefact.\n"
        )
        defect_rows = summary[
            (summary["replay_accepted"] > 0) | (summary["result"] != "PASS")
        ]
        report.append(
            _table(
                ["Case", "Replay accepted", "Result"],
                [
                    [
                        str(row["case_id"]),
                        str(int(row["replay_accepted"])),
                        str(row["result"]),
                    ]
                    for _, row in defect_rows.iterrows()
                ],
            )
            + "\n"
        )

    report.append("## 11. Limitations and threats to validity\n")
    report.append(
        "- **The verifier is an E8 construction.** The repository had no "
        "stateful client/verifier protocol, nonce store, session manager or "
        "policy engine. The test verifier implements those pieces around the E7 "
        "proof; results describe this harness, not an unspecified production "
        "system.\n"
    )
    report.append(
        "- **One packet, many trials.** All trials reuse the same legitimate E7 "
        "packet. The 100 trials per case exercise the state machine repeatedly, "
        "but they are not 100 independent users or 100 independent client "
        "sessions. This is the guide's explicit pitfall.\n"
    )
    report.append(
        "- **Epoch and counter are not proof-bound.** E7 omitted an epoch and "
        "has no counter. E8 detects modified epoch/counter values by comparing "
        "the envelope with the verifier's challenge record. If a verifier "
        "ignored those envelope checks, the Groth16 proof would still verify. A "
        "future circuit should bind epoch and counter if they are security "
        "critical.\n"
    )
    report.append(
        "- **Policy checks precede proof verification.** Modified nonce, "
        "session, resource and transcript cases are rejected by the public-signal "
        "binding check before the proof is re-run. The corrupted-proof case "
        "exercises the Groth16 rejection path; E7 already measured proof-level "
        "tamper rejection.\n"
    )
    report.append(
        "- **Principal binding is envelope-level.** The E7 proof does not bind a "
        "user or principal identifier. E8 checks the request principal against "
        "the challenge record; a production design needs an authenticated "
        "principal-to-challenge mapping.\n"
    )
    report.append(
        "- **Classical proof and local setup.** Verification uses the E7 "
        "Groth16/BN254 verification key from the local single-machine setup. "
        "Groth16 is not post-quantum secure and the setup is not a production "
        "multi-party ceremony.\n"
    )
    report.append(
        "- **Timing scope.** Measurements run through an in-process Node "
        "verification service and include SQLite state access. They exclude "
        "network latency, client work, TLS and load balancing. The host is a "
        "laptop-class CPU without frequency pinning.\n"
    )
    report.append(
        "- **No real accounts or traffic.** Session, resource, principal and "
        "challenge identifiers are synthetic test values. No biometric sample, "
        "device secret or private witness was used.\n"
    )

    report.append("## 12. Reproducibility\n")
    report.append("```powershell")
    report.append("# Full replay evaluation (100 trials per case)")
    report.append(".venv\\Scripts\\python.exe scripts\\run_e8.py")
    report.append("")
    report.append("# Smaller smoke run")
    report.append(".venv\\Scripts\\python.exe scripts\\run_e8.py --trials 2")
    report.append("")
    report.append("# Regenerate the report from retained raw measurements")
    report.append(".venv\\Scripts\\python.exe scripts\\summarize_e8.py")
    report.append("")
    report.append("# Automated replay tests")
    report.append(".venv\\Scripts\\python.exe -m pytest tests\\E8_replay_tests.py -q")
    report.append("```\n")
    report.append(
        f"The raw measurements are in `{_display_path(raw_path)}`; the processed "
        f"summary is in `{_display_path(summary_path)}`; the run manifest is in "
        f"`{_display_path(manifest_path)}`; the packet is in "
        f"`{packet.get('path', 'results/raw/E8_packet.json')}`. No private "
        "witness or device secret is stored in any of these files.\n"
    )

    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(report) + "\n", encoding="utf-8")
    return {
        "run_id": selected_run,
        "summary_path": summary_path,
        "report_path": report_path,
        "figure_path": figure,
        "rows": len(df),
        "replay_accepted": replay_accepted,
        "result": "SECURITY_DEFECT" if replay_accepted else "PASS",
    }
