"""CSV schema for E9 input-injection measurements."""

from __future__ import annotations

from typing import Any

from qpriv_zta.experiments.e6_schema import append_csv as _append_csv

BENCHMARK_FIELDS = [
    "run_id",
    "timestamp",
    "experiment_id",
    "trial_id",
    "injection_class",
    "attacker_knowledge",
    "trusted_capture_enabled",
    "target_user_pseudonym",
    "generator_seed",
    "feature_validation_pass",
    "behavioral_score",
    "behavioral_threshold",
    "behavioral_accept",
    "reconstruction_attempted",
    "reconstruction_pass",
    "reconstruction_detail",
    "hamming_to_template",
    "decode_status",
    "corrected_errors",
    "proof_generation_attempted",
    "proof_generation_pass",
    "proof_generation_detail",
    "proof_generation_ms",
    "proof_verification_attempted",
    "proof_verification_pass",
    "proof_verification_detail",
    "proof_verification_ms",
    "pipeline_ms",
    "policy_attempted",
    "policy_accept",
    "policy_detail",
    "failure_stage",
    "false_alarm",
    "backend_error",
    "input_origin",
    "proof_context_fresh",
    "epoch",
    "source_capture_index",
    "profile_sample_count",
    "notes",
]


def append_csv(path, rows: list[dict[str, Any]]) -> int:
    """Append E9 rows, validating the frozen header."""
    return _append_csv(path, BENCHMARK_FIELDS, rows)
