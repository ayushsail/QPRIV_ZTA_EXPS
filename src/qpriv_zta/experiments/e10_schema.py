"""CSV schema for E10 database-compromise measurements."""

from __future__ import annotations

from typing import Any

from qpriv_zta.experiments.e6_schema import append_csv as _append_csv

BENCHMARK_FIELDS = [
    "run_id",
    "timestamp_utc",
    "experiment_id",
    "account_pseudonym",
    "scenario",
    "scenario_name",
    "attacker_knowledge",
    "has_device_secret",
    "has_public_artifacts",
    "available_fields",
    "guessing_budget",
    "guesses_tested",
    "codeword_recovered",
    "recovered_codeword_matches_enrolled",
    "commitment_verification_oracle",
    "commitment_verification_success",
    "template_recovery_success",
    "impersonation_tested",
    "impersonation_success",
    "linkability_inference",
    "attack_time_s",
    "limitation",
    "notes",
]


def append_csv(path, rows: list[dict[str, Any]]) -> int:
    """Append E10 rows, validating the frozen header."""
    return _append_csv(path, BENCHMARK_FIELDS, rows)
