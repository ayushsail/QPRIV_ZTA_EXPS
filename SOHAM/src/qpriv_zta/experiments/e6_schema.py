"""CSV schemas and append helpers for E6 artefacts."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Iterable

from qpriv_zta.paths import ensure_directory

BENCHMARK_FIELDS = [
    "run_id",
    "timestamp_utc",
    "experiment_id",
    "phase",
    "reportable",
    "backend",
    "python_binding_version",
    "native_liboqs_version",
    "parameter_set",
    "nist_level",
    "operation",
    "batch",
    "iteration",
    "duration_ns",
    "duration_ms",
    "success",
    "error_type",
    "error_message",
    "message_kind",
    "message_bytes",
    "public_key_bytes",
    "secret_key_bytes",
    "signature_bytes",
    "message_sha256",
    "public_key_sha256",
    "signature_sha256",
    "timer",
    "gc_disabled",
    "os",
    "cpu",
    "notes",
]

DESCRIPTOR_FIELDS = [
    "run_id",
    "timestamp_utc",
    "experiment_id",
    "parameter_set",
    "protocol",
    "protocol_version",
    "descriptor_type",
    "server_identity",
    "kem_algorithm",
    "kem_public_key_sha256",
    "key_id",
    "signature_algorithm",
    "not_before",
    "not_after",
    "session_id",
    "challenge_id",
    "descriptor_sha256",
    "descriptor_bytes",
    "public_key_bytes",
    "public_key_sha256",
    "signature_bytes",
    "signature_sha256",
    "initial_verification",
    "verification_error",
]

VERIFICATION_FIELDS = [
    "run_id",
    "timestamp_utc",
    "experiment_id",
    "parameter_set",
    "case_id",
    "case_description",
    "expected_accept",
    "observed_accept",
    "passed",
    "trial",
    "duration_ns",
    "duration_ms",
    "error_type",
    "error_message",
    "message_bytes",
    "public_key_bytes",
    "signature_bytes",
    "message_sha256",
    "public_key_sha256",
    "signature_sha256",
    "notes",
]

AVAILABILITY_FIELDS = [
    "run_id",
    "timestamp_utc",
    "experiment_id",
    "parameter_set",
    "backend",
    "native_liboqs_version",
    "available",
    "status",
    "alg_version",
    "claimed_nist_level",
    "expected_public_key_bytes",
    "actual_public_key_bytes",
    "expected_secret_key_bytes",
    "actual_secret_key_bytes",
    "expected_signature_bytes",
    "actual_signature_bytes",
    "sizes_match",
    "reason",
]


def append_csv(path: Path, fieldnames: list[str], rows: Iterable[dict[str, Any]]) -> int:
    """Append rows to a CSV, creating it with a header if necessary.

    Existing files are never truncated. The header is validated so that a
    schema change cannot silently mix incompatible rows.
    """
    path = Path(path)
    ensure_directory(path.parent)
    rows = list(rows)
    if not rows:
        return 0

    write_header = not path.exists() or path.stat().st_size == 0
    if not write_header:
        with path.open("r", newline="", encoding="utf-8") as existing:
            header = next(csv.reader(existing), None)
        if header != fieldnames:
            raise ValueError(
                f"CSV schema mismatch in {path}: expected {fieldnames}, found {header}"
            )

    expected_fields = set(fieldnames)
    for index, row in enumerate(rows):
        missing = expected_fields.difference(row)
        if missing:
            raise ValueError(
                f"row {index} is missing required fields for {path}: {sorted(missing)}"
            )

    with path.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="raise")
        if write_header:
            writer.writeheader()
        for row in rows:
            writer.writerow({name: _csv_value(row.get(name)) for name in fieldnames})
    return len(rows)


def _csv_value(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "True" if value else "False"
    return value


def as_bool(value: Any) -> bool:
    """Parse a CSV boolean without treating NaN as true."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    text = str(value).strip().lower()
    return text in {"true", "1", "yes", "y"}
