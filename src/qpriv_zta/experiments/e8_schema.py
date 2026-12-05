"""CSV schema for E8 replay measurements.

The column order follows the E8 schema in the experiment guide, with explicit
replay accounting columns so the legitimate control submission in the
duplicate, concurrent and restart cases is not confused with an accepted
replay.
"""

from __future__ import annotations

from typing import Any

from qpriv_zta.experiments.e6_schema import append_csv as _append_csv

BENCHMARK_FIELDS = [
    "run_id",
    "timestamp",
    "experiment_id",
    "trial_id",
    "case_id",
    "case_description",
    "original_challenge_id",
    "current_challenge_id",
    "nonce_relation",
    "session_relation",
    "resource_relation",
    "epoch_relation",
    "expiry_status",
    "attempts",
    "accepted",
    "rejected",
    "legitimate_attempts",
    "legitimate_accepted",
    "replay_attempts",
    "replay_accepted",
    "replay_success_rate",
    "rejection_stage",
    "time_to_reject_ms",
    "time_to_reject_max_ms",
    "time_to_accept_ms",
    "verifier_state_error",
    "consumed_after",
    "state_consistent",
    "expected_accepts",
    "proof_verified_count",
    "seed",
    "os",
    "notes",
]


def append_csv(path, rows: list[dict[str, Any]]) -> int:
    """Append E8 rows, validating the frozen header."""
    return _append_csv(path, BENCHMARK_FIELDS, rows)
