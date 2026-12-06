"""CSV schema for E7 ZKP measurements.

The column order follows the E7 schema in the experiment guide. Four
traceability columns are appended at the end: ``case_id``, ``case_description``,
``proof_sha256`` and ``public_signals_sha256``. They contain only public data.
"""

from __future__ import annotations

from typing import Any

from qpriv_zta.experiments.e6_schema import append_csv as _append_csv

BENCHMARK_FIELDS = [
    "run_id",
    "timestamp",
    "experiment_id",
    "backend",
    "backend_version",
    "circom_version",
    "snarkjs_version",
    "circuit_hash",
    "n",
    "k",
    "t",
    "constraints",
    "public_signals",
    "private_signals",
    "wires",
    "phase",
    "operation",
    "iteration",
    "duration_ms",
    "proof_bytes",
    "vk_bytes",
    "pk_bytes",
    "peak_rss_mb",
    "valid",
    "failure_stage",
    "seed",
    "os",
    "cpu",
    "notes",
    "case_id",
    "case_description",
    "proof_sha256",
    "public_signals_sha256",
]


def append_csv(path, rows: list[dict[str, Any]]) -> int:
    """Append E7 rows, validating the frozen header."""
    return _append_csv(path, BENCHMARK_FIELDS, rows)
