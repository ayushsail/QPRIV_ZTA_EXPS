"""Run the P5 repeated-trial evaluation and write raw and aggregate evidence.

P5 executes 100 fresh trials for each of the 23 P4 scenarios against both the
unchanged protected reference and the corresponding naive control.  The raw
trial evidence is written as JSONL; the aggregate evidence is written as JSON.
No private keys, seeds, shared secrets, derived session keys or confirmation
tags are written.

Use ``--from-raw`` to recompute the aggregate evidence from an existing raw
JSONL file without rerunning the trials.  This is useful when only reporting
or hashing code has changed and the raw trial evidence must be preserved.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
SRC_DIR = REPO_ROOT / "src"

for path in (SRC_DIR, SCRIPT_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import p5_harness  # noqa: E402

EVIDENCE_PATH = SCRIPT_DIR / "P5_evidence.json"
RAW_DIR = SCRIPT_DIR / "results" / "raw"
RAW_PATH = RAW_DIR / "P5_trials.jsonl"
TRIALS_PER_SCENARIO = p5_harness.TRIALS_PER_SCENARIO


def _side_summary(side: dict) -> str:
    accepted = side["accepted"]
    total = side["trials"]
    reasons = side["rejection_reasons"]
    reason_text = ", ".join(
        f"{reason}={count}" for reason, count in reasons.items()
    )
    text = f"accepted={accepted}/{total}"
    if reason_text:
        text += f" ({reason_text})"
    return text


def _progress(spec, scenario_records) -> None:
    protected = p5_harness._side_stats(  # noqa: SLF001
        scenario_records, "protected"
    )
    naive = p5_harness._side_stats(  # noqa: SLF001
        scenario_records, "naive"
    )
    status = (
        "PASS"
        if all(record["status"] == "PASS" for record in scenario_records)
        else "FAIL"
    )
    print(
        f"  {spec.scenario_id}: {status} "
        f"protected[{_side_summary(protected)}] "
        f"naive[{_side_summary(naive)}]"
    )


def _write_outputs(evidence: dict, records: list[dict]) -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    raw_text = "".join(
        json.dumps(record, sort_keys=True) + "\n" for record in records
    )
    # Write exact bytes so the recorded hash matches the on-disk file on
    # every platform; Path.write_text would translate LF to CRLF on Windows.
    raw_bytes = raw_text.encode("utf-8")
    RAW_PATH.write_bytes(raw_bytes)

    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if raw_sha256 != evidence["raw_trials_sha256"]:
        raise RuntimeError(
            "raw trial hash does not match the aggregate evidence"
        )

    evidence["raw_trials_path"] = RAW_PATH.relative_to(
        REPO_ROOT
    ).as_posix()
    evidence["raw_trials_sha256"] = raw_sha256
    evidence["reproduction"] = {
        "run_command": (
            "python experiments\\E11_key_substitution\\run_p5.py"
        ),
        "aggregate_from_raw_command": (
            "python experiments\\E11_key_substitution\\run_p5.py "
            "--from-raw"
        ),
        "p5_test_command": (
            "python -m pytest "
            "experiments\\E11_key_substitution\\test_p5.py"
        ),
        "integrated_test_command": (
            "python -m pytest tests "
            "experiments\\E11_key_substitution\\test_p4.py "
            "experiments\\E11_key_substitution\\test_p5.py"
        ),
        "evidence_generator": (
            "experiments/E11_key_substitution/p5_harness.py"
        ),
    }

    EVIDENCE_PATH.write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    summary = evidence["summary"]
    print(
        f"\nP5 evidence written to {EVIDENCE_PATH} "
        f"({summary['total_trials']} trials)"
    )
    print(
        f"Raw trial evidence written to {RAW_PATH} "
        f"({RAW_PATH.stat().st_size} bytes)"
    )
    print(
        "Summary: "
        f"all_expected={summary['all_expected']}, "
        f"unexpected_trials={summary['unexpected_trials']}, "
        f"protected_unexpected={summary['protected_unexpected']}, "
        f"naive_unexpected={summary['naive_unexpected']}"
    )
    print(
        "Protected overall: "
        + _side_summary(evidence["protected"])
    )
    print("Naive overall: " + _side_summary(evidence["naive"]))
    print(
        "Attacker decapsulation success counts: "
        f"protected={evidence['attacker_decapsulation']['protected']['success_count']}, "
        f"naive={evidence['attacker_decapsulation']['naive']['success_count']}"
    )
    print(
        "Cleanup failures: "
        f"protected={evidence['session_cleanup']['protected_failure_count']}, "
        f"naive={evidence['session_cleanup']['naive_failure_count']}"
    )
    print(
        f"Duration: {evidence['duration_seconds']} s "
        "(reproducibility only)"
    )


def _regenerate_from_raw() -> int:
    if not RAW_PATH.exists():
        print(
            f"Cannot regenerate: raw trial evidence not found at {RAW_PATH}",
            file=sys.stderr,
        )
        return 2

    records = [
        json.loads(line)
        for line in RAW_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    duration = 0.0
    if EVIDENCE_PATH.exists():
        previous = json.loads(
            EVIDENCE_PATH.read_text(encoding="utf-8")
        )
        duration = float(previous.get("duration_seconds", 0.0))

    evidence = p5_harness._aggregate(  # noqa: SLF001
        records, TRIALS_PER_SCENARIO, duration
    )
    _write_outputs(evidence, records)
    return 0 if evidence["summary"]["all_expected"] else 1


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if "--from-raw" in arguments:
        return _regenerate_from_raw()

    print(
        f"P5: {len(p5_harness.SCENARIOS)} scenarios x "
        f"{TRIALS_PER_SCENARIO} trials = "
        f"{len(p5_harness.SCENARIOS) * TRIALS_PER_SCENARIO} trials"
    )
    evidence, records = p5_harness.run_all(
        trials_per_scenario=TRIALS_PER_SCENARIO,
        progress=_progress,
    )
    _write_outputs(evidence, records)
    return 0 if evidence["summary"]["all_expected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
