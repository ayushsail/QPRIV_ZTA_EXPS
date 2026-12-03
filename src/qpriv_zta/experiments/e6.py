"""Experiment E6: benchmark ML-DSA-44, ML-DSA-65 and ML-DSA-87.

The harness measures the Python-visible liboqs operation boundary with
``time.perf_counter_ns()``. It records the protocol descriptor, sizes, negative
verification tests, raw timings, environment and library provenance. It does
not fabricate, filter or replace failed measurements.
"""

from __future__ import annotations

import gc
import json
import os
import random
import secrets
import sys
import time
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import yaml

from qpriv_zta.canonical import (
    ProtocolDescriptor,
    descriptor_field_names,
    hash_kem_public_key,
    sha256_hex,
)
from qpriv_zta.crypto import pqc
from qpriv_zta.environment import collect_environment, sha256_file, utc_now_iso
from qpriv_zta.experiments.e6_schema import (
    AVAILABILITY_FIELDS,
    BENCHMARK_FIELDS,
    DESCRIPTOR_FIELDS,
    VERIFICATION_FIELDS,
    append_csv,
)
from qpriv_zta.paths import REPO_ROOT, ensure_directory

EXPERIMENT_ID = "E6"
TIMER_NAME = "time.perf_counter_ns"
DEFAULT_CONFIG = REPO_ROOT / "configs" / "e6_config.yaml"


# ---------------------------------------------------------------------------
# Configuration and small helpers
# ---------------------------------------------------------------------------


def load_config(path: Path = DEFAULT_CONFIG) -> dict[str, Any]:
    """Load and validate the E6 configuration."""
    path = Path(path)
    with path.open("r", encoding="utf-8") as handle:
        config = yaml.safe_load(handle)
    if not isinstance(config, dict):
        raise ValueError("E6 configuration must be a YAML mapping")
    for section in ("experiment", "descriptor", "signature", "paths"):
        if section not in config or not isinstance(config[section], dict):
            raise ValueError(f"E6 configuration is missing section {section!r}")
    experiment = config["experiment"]
    for key in ("iterations", "warmup_iterations", "batch_size", "negative_trials"):
        if int(experiment.get(key, 0)) < (0 if key == "warmup_iterations" else 1):
            raise ValueError(f"experiment.{key} has an invalid value")
    if int(experiment["batch_size"]) > int(experiment["iterations"]):
        raise ValueError("experiment.batch_size must not exceed experiment.iterations")
    timer = experiment.get("timer", TIMER_NAME)
    if timer != TIMER_NAME:
        raise ValueError(
            f"experiment.timer must be {TIMER_NAME!r}; the harness has no implementation of {timer!r}"
        )
    parameter_sets = config["signature"].get("parameter_sets", [])
    if not parameter_sets:
        raise ValueError("signature.parameter_sets must not be empty")
    for parameter_set in parameter_sets:
        if parameter_set not in pqc.ML_DSA_PARAMETER_SETS:
            raise ValueError(
                f"Unsupported parameter set {parameter_set!r}; "
                f"expected one of {pqc.ML_DSA_PARAMETER_SETS}"
            )
    expected = config["signature"].get("expected_sizes", {})
    for parameter_set in parameter_sets:
        if parameter_set not in expected:
            raise ValueError(f"signature.expected_sizes is missing {parameter_set}")
    return config


def make_run_id(now: datetime | None = None) -> str:
    """Create a sortable, unique run identifier."""
    moment = now or datetime.now(timezone.utc)
    return f"{EXPERIMENT_ID}-{moment.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"


def _timestamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _short_error(exc: BaseException) -> tuple[str, str]:
    return type(exc).__name__, str(exc)[:500]


def _safe_hash(data: bytes | None) -> str:
    return sha256_hex(data) if data is not None else ""


def _relative(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path.resolve())


def _flip_bit(data: bytes, rng: random.Random) -> bytes:
    if not data:
        return data
    bit_index = rng.randrange(len(data) * 8)
    byte_index, bit_offset = divmod(bit_index, 8)
    mutable = bytearray(data)
    mutable[byte_index] ^= 1 << bit_offset
    return bytes(mutable)


# ---------------------------------------------------------------------------
# Descriptor creation and tampering
# ---------------------------------------------------------------------------


def build_descriptor(
    config: dict[str, Any],
    parameter_set: str,
    kem_public_key_sha256: str,
    run_start: datetime,
) -> ProtocolDescriptor:
    """Build the protocol descriptor that E6 signs for one parameter set."""
    descriptor_config = config["descriptor"]
    not_before = run_start.astimezone(timezone.utc).replace(microsecond=0)
    not_after = not_before + timedelta(days=int(descriptor_config["validity_days"]))
    return ProtocolDescriptor(
        protocol=str(descriptor_config["protocol"]),
        protocol_version=str(descriptor_config["protocol_version"]),
        descriptor_type=str(descriptor_config["descriptor_type"]),
        server_identity=str(descriptor_config["server_identity"]),
        kem_algorithm=str(descriptor_config["kem_algorithm"]),
        kem_public_key_sha256=kem_public_key_sha256,
        key_id=f"qpriv-{EXPERIMENT_ID.lower()}-{parameter_set.lower()}-{uuid.uuid4().hex}",
        signature_algorithm=parameter_set,
        not_before=_timestamp(not_before),
        not_after=_timestamp(not_after),
        session_id=str(uuid.uuid4()),
        challenge_id=str(uuid.uuid4()),
    )


def tamper_descriptor(descriptor: ProtocolDescriptor, field_name: str) -> ProtocolDescriptor:
    """Return a descriptor with one field modified in a valid, deterministic way."""
    if field_name not in descriptor_field_names():
        raise ValueError(f"unknown descriptor field: {field_name!r}")
    current = getattr(descriptor, field_name)
    if field_name == "kem_public_key_sha256":
        replacement = ("1" if current[0] != "1" else "2") + current[1:]
    elif field_name == "not_before":
        replacement = _timestamp(
            datetime.fromisoformat(descriptor.not_before.replace("Z", "+00:00"))
            - timedelta(seconds=1)
        )
    elif field_name == "not_after":
        replacement = _timestamp(
            datetime.fromisoformat(descriptor.not_after.replace("Z", "+00:00"))
            + timedelta(days=1)
        )
    elif field_name == "signature_algorithm":
        replacement = "ML-DSA-44" if current != "ML-DSA-44" else "ML-DSA-65"
    else:
        replacement = current + "-tampered"
    return replace(descriptor, **{field_name: replacement})


# ---------------------------------------------------------------------------
# Verification test matrix
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerificationCase:
    case_id: str
    description: str
    expected_accept: bool
    kind: str
    field_name: str | None = None


def verification_cases() -> list[VerificationCase]:
    """Return the positive and negative verification cases in a stable order."""
    cases = [
        VerificationCase(
            case_id="P01_valid",
            description="Valid descriptor and valid signature",
            expected_accept=True,
            kind="valid",
        )
    ]
    index = 1
    for field_name in descriptor_field_names():
        cases.append(
            VerificationCase(
                case_id=f"N{index:02d}_modified_descriptor_{field_name}",
                description=f"Modified descriptor field: {field_name}",
                expected_accept=False,
                kind="descriptor_field",
                field_name=field_name,
            )
        )
        index += 1
    cases.extend(
        [
            VerificationCase(
                case_id=f"N{index:02d}_modified_descriptor_raw_byte",
                description="One random bit flipped in canonical descriptor bytes",
                expected_accept=False,
                kind="descriptor_raw_byte",
            ),
            VerificationCase(
                case_id="N14_modified_signature_bitflip",
                description="One random bit flipped in a valid signature",
                expected_accept=False,
                kind="signature_bitflip",
            ),
            VerificationCase(
                case_id="N15_modified_signature_truncated",
                description="Valid signature truncated by one byte",
                expected_accept=False,
                kind="signature_truncated",
            ),
            VerificationCase(
                case_id="N16_modified_signature_appended",
                description="One zero byte appended to a valid signature",
                expected_accept=False,
                kind="signature_appended",
            ),
            VerificationCase(
                case_id="N17_unrelated_signing_key",
                description="Valid signature checked with an unrelated public key",
                expected_accept=False,
                kind="unrelated_key",
            ),
            VerificationCase(
                case_id="N18_empty_signature",
                description="Empty signature",
                expected_accept=False,
                kind="empty_signature",
            ),
            VerificationCase(
                case_id="N19_empty_message",
                description="Valid descriptor signature checked against an empty message",
                expected_accept=False,
                kind="empty_message",
            ),
            VerificationCase(
                case_id="N20_truncated_public_key",
                description="Valid signature checked with a truncated public key",
                expected_accept=False,
                kind="truncated_public_key",
            ),
        ]
    )
    # The numeric prefixes above were written before the number of descriptor
    # fields was fixed. Re-number non-descriptor cases so the final list is
    # monotonic even if the descriptor schema changes.
    descriptor_count = len(descriptor_field_names())
    suffix_start = 1 + descriptor_count
    kind_order = [
        "descriptor_raw_byte",
        "signature_bitflip",
        "signature_truncated",
        "signature_appended",
        "unrelated_key",
        "empty_signature",
        "empty_message",
        "truncated_public_key",
    ]
    result: list[VerificationCase] = []
    for case in cases:
        if case.kind == "valid" or case.kind == "descriptor_field":
            result.append(case)
            continue
        position = suffix_start + kind_order.index(case.kind)
        result.append(
            VerificationCase(
                case_id=f"N{position:02d}_{case.kind}",
                description=case.description,
                expected_accept=False,
                kind=case.kind,
            )
        )
    return result


def _case_inputs(
    case: VerificationCase,
    descriptor: ProtocolDescriptor,
    signature: bytes,
    public_key: bytes,
    unrelated_public_key: bytes,
    rng: random.Random,
) -> tuple[bytes, bytes, bytes, str]:
    message = descriptor.canonical_bytes()
    if case.kind == "valid":
        return message, signature, public_key, ""
    if case.kind == "descriptor_field":
        assert case.field_name is not None
        tampered = tamper_descriptor(descriptor, case.field_name)
        return (
            tampered.canonical_bytes(),
            signature,
            public_key,
            "signature generated over the original descriptor",
        )
    if case.kind == "descriptor_raw_byte":
        return (
            _flip_bit(message, rng),
            signature,
            public_key,
            "signature generated over the original descriptor",
        )
    if case.kind == "signature_bitflip":
        return message, _flip_bit(signature, rng), public_key, "one signature bit flipped"
    if case.kind == "signature_truncated":
        return message, signature[:-1], public_key, "one signature byte removed"
    if case.kind == "signature_appended":
        return message, signature + b"\x00", public_key, "one zero byte appended"
    if case.kind == "unrelated_key":
        return message, signature, unrelated_public_key, "public key from a different signing key"
    if case.kind == "empty_signature":
        return message, b"", public_key, "empty signature bytes"
    if case.kind == "empty_message":
        return b"", signature, public_key, "empty message bytes"
    if case.kind == "truncated_public_key":
        return message, signature, public_key[:-1], "one public-key byte removed"
    raise ValueError(f"unknown verification case kind: {case.kind}")


# ---------------------------------------------------------------------------
# Timed operation loops
# ---------------------------------------------------------------------------


def _common_row(
    *,
    run_id: str,
    environment: dict[str, Any],
    backend: dict[str, Any],
    parameter_set: str,
    details: pqc.SignatureDetails,
    operation: str,
    batch: int,
    iteration: int,
    phase: str,
    reportable: bool,
    message_bytes: int,
    message_sha256: str,
    gc_disabled: bool,
    notes: str,
) -> dict[str, Any]:
    return {
        "run_id": run_id,
        "timestamp_utc": "",
        "experiment_id": EXPERIMENT_ID,
        "phase": phase,
        "reportable": reportable,
        "backend": backend.get("name", "liboqs-python"),
        "python_binding_version": backend.get("python_binding_version", ""),
        "native_liboqs_version": backend.get("native_liboqs_version", ""),
        "parameter_set": parameter_set,
        "nist_level": details.claimed_nist_level,
        "operation": operation,
        "batch": batch,
        "iteration": iteration,
        "duration_ns": "",
        "duration_ms": "",
        "success": "",
        "error_type": "",
        "error_message": "",
        "message_kind": "protocol_descriptor",
        "message_bytes": message_bytes,
        "public_key_bytes": "",
        "secret_key_bytes": details.secret_key_bytes,
        "signature_bytes": "",
        "message_sha256": message_sha256,
        "public_key_sha256": "",
        "signature_sha256": "",
        "timer": TIMER_NAME,
        "gc_disabled": gc_disabled,
        "os": environment.get("os", ""),
        "cpu": environment.get("cpu", ""),
        "notes": notes,
    }


def _finish_row(
    row: dict[str, Any],
    *,
    start_ns: int,
    end_ns: int,
    success: bool,
    error: BaseException | None = None,
    public_key: bytes | None = None,
    signature: bytes | None = None,
) -> dict[str, Any]:
    row["timestamp_utc"] = utc_now_iso()
    row["duration_ns"] = int(end_ns - start_ns)
    row["duration_ms"] = row["duration_ns"] / 1_000_000.0
    row["success"] = bool(success)
    if error is not None:
        row["error_type"], row["error_message"] = _short_error(error)
    if public_key is not None:
        row["public_key_bytes"] = len(public_key)
        row["public_key_sha256"] = _safe_hash(public_key)
    if signature is not None:
        row["signature_bytes"] = len(signature)
        row["signature_sha256"] = _safe_hash(signature)
    return row


def run_keygen_loop(
    signer: pqc.MlDsaSigner,
    *,
    run_id: str,
    environment: dict[str, Any],
    backend: dict[str, Any],
    details: pqc.SignatureDetails,
    message_bytes: int,
    message_sha256: str,
    iterations: int,
    warmup_iterations: int,
    batch_size: int,
    gc_disabled: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Time key generation; return (measured_rows, warmup_rows)."""
    measured: list[dict[str, Any]] = []
    warmup: list[dict[str, Any]] = []
    for phase, count, target, reportable in (
        ("warmup", warmup_iterations, warmup, False),
        ("measured", iterations, measured, True),
    ):
        for index in range(count):
            row = _common_row(
                run_id=run_id,
                environment=environment,
                backend=backend,
                parameter_set=signer.parameter_set,
                details=details,
                operation="keygen",
                batch=index // batch_size,
                iteration=index,
                phase=phase,
                reportable=reportable,
                message_bytes=message_bytes,
                message_sha256=message_sha256,
                gc_disabled=gc_disabled,
                notes="ML-DSA key generation; secret key remains inside native object",
            )
            start = time.perf_counter_ns()
            error: BaseException | None = None
            public_key: bytes | None = None
            try:
                public_key = signer.generate_keypair()
            except Exception as exc:  # retain operation failures as failed trials
                error = exc
            end = time.perf_counter_ns()
            target.append(
                _finish_row(
                    row,
                    start_ns=start,
                    end_ns=end,
                    success=error is None,
                    error=error,
                    public_key=public_key,
                )
            )
    return measured, warmup


def run_sign_loop(
    signer: pqc.MlDsaSigner,
    *,
    descriptor_bytes: bytes,
    public_key: bytes,
    run_id: str,
    environment: dict[str, Any],
    backend: dict[str, Any],
    details: pqc.SignatureDetails,
    iterations: int,
    warmup_iterations: int,
    batch_size: int,
    gc_disabled: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bytes | None]:
    """Time signing; return measured rows, warmup rows and the last valid signature."""
    measured: list[dict[str, Any]] = []
    warmup: list[dict[str, Any]] = []
    last_signature: bytes | None = None
    for phase, count, target, reportable in (
        ("warmup", warmup_iterations, warmup, False),
        ("measured", iterations, measured, True),
    ):
        for index in range(count):
            row = _common_row(
                run_id=run_id,
                environment=environment,
                backend=backend,
                parameter_set=signer.parameter_set,
                details=details,
                operation="sign",
                batch=index // batch_size,
                iteration=index,
                phase=phase,
                reportable=reportable,
                message_bytes=len(descriptor_bytes),
                message_sha256=_safe_hash(descriptor_bytes),
                gc_disabled=gc_disabled,
                notes="liboqs default randomized ML-DSA signing over canonical descriptor",
            )
            start = time.perf_counter_ns()
            error: BaseException | None = None
            signature: bytes | None = None
            try:
                signature = signer.sign(descriptor_bytes)
                last_signature = signature
            except Exception as exc:
                error = exc
            end = time.perf_counter_ns()
            target.append(
                _finish_row(
                    row,
                    start_ns=start,
                    end_ns=end,
                    success=error is None,
                    error=error,
                    public_key=public_key,
                    signature=signature,
                )
            )
    return measured, warmup, last_signature


def run_verify_loop(
    verifier: pqc.MlDsaVerifier,
    *,
    descriptor_bytes: bytes,
    public_key: bytes,
    signatures: list[bytes],
    run_id: str,
    environment: dict[str, Any],
    backend: dict[str, Any],
    details: pqc.SignatureDetails,
    iterations: int,
    warmup_iterations: int,
    batch_size: int,
    gc_disabled: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Time verification of pre-generated valid signatures."""
    if not signatures:
        raise ValueError("verification benchmark needs at least one signature")
    measured: list[dict[str, Any]] = []
    warmup: list[dict[str, Any]] = []
    for phase, count, target, reportable in (
        ("warmup", warmup_iterations, warmup, False),
        ("measured", iterations, measured, True),
    ):
        for index in range(count):
            signature = signatures[index % len(signatures)]
            row = _common_row(
                run_id=run_id,
                environment=environment,
                backend=backend,
                parameter_set=verifier.parameter_set,
                details=details,
                operation="verify",
                batch=index // batch_size,
                iteration=index,
                phase=phase,
                reportable=reportable,
                message_bytes=len(descriptor_bytes),
                message_sha256=_safe_hash(descriptor_bytes),
                gc_disabled=gc_disabled,
                notes="verification of signatures generated outside the timed region",
            )
            start = time.perf_counter_ns()
            error: BaseException | None = None
            result: pqc.VerificationResult | None = None
            try:
                result = verifier.verify(descriptor_bytes, signature, public_key)
            except Exception as exc:
                error = exc
            end = time.perf_counter_ns()
            success = bool(result.accepted) if result is not None else False
            if result is not None and result.error_type:
                error_type = result.error_type
                error_message = result.error_message or ""
            elif error is not None:
                error_type, error_message = _short_error(error)
            else:
                error_type, error_message = "", ""
            finished = _finish_row(
                row,
                start_ns=start,
                end_ns=end,
                success=success,
                public_key=public_key,
                signature=signature,
            )
            if error_type:
                finished["error_type"] = error_type
                finished["error_message"] = error_message
            target.append(finished)
    return measured, warmup


# ---------------------------------------------------------------------------
# Negative verification tests
# ---------------------------------------------------------------------------


def run_verification_cases(
    *,
    signer: pqc.MlDsaSigner,
    verifier: pqc.MlDsaVerifier,
    descriptor: ProtocolDescriptor,
    public_key: bytes,
    unrelated_public_key: bytes,
    parameter_set: str,
    run_id: str,
    trials: int,
    seed: int,
    gc_disabled: bool,
) -> tuple[list[dict[str, Any]], bool]:
    """Run positive and negative verification cases; return rows and pass flag."""
    rows: list[dict[str, Any]] = []
    rng = random.Random(seed)
    descriptor_bytes = descriptor.canonical_bytes()
    all_passed = True
    for case in verification_cases():
        for trial in range(trials):
            signature: bytes | None = None
            signing_error: BaseException | None = None
            try:
                signature = signer.sign(descriptor_bytes)
            except Exception as exc:
                signing_error = exc

            if signing_error is not None:
                row = {
                    "run_id": run_id,
                    "timestamp_utc": utc_now_iso(),
                    "experiment_id": EXPERIMENT_ID,
                    "parameter_set": parameter_set,
                    "case_id": case.case_id,
                    "case_description": case.description,
                    "expected_accept": case.expected_accept,
                    "observed_accept": False,
                    "passed": False,
                    "trial": trial,
                    "duration_ns": "",
                    "duration_ms": "",
                    "error_type": "SigningError",
                    "error_message": str(signing_error)[:500],
                    "message_bytes": len(descriptor_bytes),
                    "public_key_bytes": len(public_key),
                    "signature_bytes": "",
                    "message_sha256": _safe_hash(descriptor_bytes),
                    "public_key_sha256": _safe_hash(public_key),
                    "signature_sha256": "",
                    "notes": "test setup failed before verification",
                }
                rows.append(row)
                all_passed = False
                continue

            assert signature is not None
            message, candidate_signature, candidate_key, note = _case_inputs(
                case,
                descriptor,
                signature,
                public_key,
                unrelated_public_key,
                rng,
            )
            start = time.perf_counter_ns()
            error: BaseException | None = None
            result: pqc.VerificationResult | None = None
            try:
                result = verifier.verify(message, candidate_signature, candidate_key)
            except Exception as exc:
                error = exc
            end = time.perf_counter_ns()

            observed = bool(result.accepted) if result is not None else False
            if result is not None and result.error_type:
                error_type = result.error_type
                error_message = result.error_message or ""
            elif error is not None:
                error_type, error_message = _short_error(error)
            else:
                error_type, error_message = "", ""
            passed = observed == case.expected_accept
            if passed is False:
                all_passed = False
            rows.append(
                {
                    "run_id": run_id,
                    "timestamp_utc": utc_now_iso(),
                    "experiment_id": EXPERIMENT_ID,
                    "parameter_set": parameter_set,
                    "case_id": case.case_id,
                    "case_description": case.description,
                    "expected_accept": case.expected_accept,
                    "observed_accept": observed,
                    "passed": passed,
                    "trial": trial,
                    "duration_ns": int(end - start),
                    "duration_ms": (end - start) / 1_000_000.0,
                    "error_type": error_type,
                    "error_message": error_message,
                    "message_bytes": len(message),
                    "public_key_bytes": len(candidate_key),
                    "signature_bytes": len(candidate_signature),
                    "message_sha256": _safe_hash(message),
                    "public_key_sha256": _safe_hash(candidate_key),
                    "signature_sha256": _safe_hash(candidate_signature),
                    "notes": note,
                }
            )
    return rows, all_passed


# ---------------------------------------------------------------------------
# Availability, descriptor setup and manifest
# ---------------------------------------------------------------------------


def availability_rows(
    *,
    config: dict[str, Any],
    run_id: str,
    backend: dict[str, Any],
    enabled_signatures: set[str],
) -> tuple[list[dict[str, Any]], dict[str, pqc.SignatureDetails]]:
    """Build availability rows and identify usable parameter sets."""
    rows: list[dict[str, Any]] = []
    details_by_parameter_set: dict[str, pqc.SignatureDetails] = {}
    for parameter_set in config["signature"]["parameter_sets"]:
        expected = config["signature"]["expected_sizes"][parameter_set]
        available = parameter_set in enabled_signatures
        reason = ""
        status = "UNAVAILABLE"
        details: pqc.SignatureDetails | None = None
        sizes_match = False
        if available:
            try:
                details = pqc.get_signature_details(parameter_set)
            except pqc.LibOqsUnavailableError as exc:
                available = False
                reason = str(exc)
            else:
                sizes_match = (
                    details.public_key_bytes == int(expected["public_key"])
                    and details.secret_key_bytes == int(expected["secret_key"])
                    and details.signature_bytes == int(expected["signature"])
                )
                status = "AVAILABLE" if sizes_match else "SIZE_MISMATCH"
                if sizes_match:
                    details_by_parameter_set[parameter_set] = details
                else:
                    reason = (
                        "liboqs reported sizes do not match the configured "
                        "FIPS 204 parameter sizes"
                    )
        if not available and not reason:
            reason = (
                "parameter set not enabled in the locally built liboqs library; "
                "enabled algorithms: " + ", ".join(sorted(enabled_signatures))
            )
        rows.append(
            {
                "run_id": run_id,
                "timestamp_utc": utc_now_iso(),
                "experiment_id": EXPERIMENT_ID,
                "parameter_set": parameter_set,
                "backend": backend.get("name", "liboqs-python"),
                "native_liboqs_version": backend.get("native_liboqs_version", ""),
                "available": available,
                "status": status,
                "alg_version": details.version if details else "",
                "claimed_nist_level": details.claimed_nist_level if details else "",
                "expected_public_key_bytes": int(expected["public_key"]),
                "actual_public_key_bytes": details.public_key_bytes if details else "",
                "expected_secret_key_bytes": int(expected["secret_key"]),
                "actual_secret_key_bytes": details.secret_key_bytes if details else "",
                "expected_signature_bytes": int(expected["signature"]),
                "actual_signature_bytes": details.signature_bytes if details else "",
                "sizes_match": sizes_match,
                "reason": reason,
            }
        )
    return rows, details_by_parameter_set


def _descriptor_record(
    *,
    run_id: str,
    parameter_set: str,
    descriptor: ProtocolDescriptor,
    public_key: bytes,
    signature: bytes,
    verification: pqc.VerificationResult,
) -> dict[str, Any]:
    return {
        "run_id": run_id,
        "timestamp_utc": utc_now_iso(),
        "experiment_id": EXPERIMENT_ID,
        "parameter_set": parameter_set,
        "protocol": descriptor.protocol,
        "protocol_version": descriptor.protocol_version,
        "descriptor_type": descriptor.descriptor_type,
        "server_identity": descriptor.server_identity,
        "kem_algorithm": descriptor.kem_algorithm,
        "kem_public_key_sha256": descriptor.kem_public_key_sha256,
        "key_id": descriptor.key_id,
        "signature_algorithm": descriptor.signature_algorithm,
        "not_before": descriptor.not_before,
        "not_after": descriptor.not_after,
        "session_id": descriptor.session_id,
        "challenge_id": descriptor.challenge_id,
        "descriptor_sha256": descriptor.digest_hex(),
        "descriptor_bytes": len(descriptor.canonical_bytes()),
        "public_key_bytes": len(public_key),
        "public_key_sha256": _safe_hash(public_key),
        "signature_bytes": len(signature),
        "signature_sha256": _safe_hash(signature),
        "initial_verification": verification.accepted,
        "verification_error": verification.error_type or "",
    }


def write_manifest(manifest: dict[str, Any], repo_root: Path) -> tuple[Path, Path]:
    """Write a run-specific manifest and a convenience copy of the latest one."""
    manifest_dir = ensure_directory(repo_root / "results" / "raw" / "manifests")
    run_path = manifest_dir / f"E6_run_{manifest['run_id']}.json"
    run_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    latest_path = repo_root / "results" / "raw" / "E6_run_manifest.json"
    latest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return run_path, latest_path


# ---------------------------------------------------------------------------
# Main E6 entry point
# ---------------------------------------------------------------------------


def run_e6(
    config_path: Path = DEFAULT_CONFIG,
    *,
    iterations: int | None = None,
    warmup_iterations: int | None = None,
    batch_size: int | None = None,
    negative_trials: int | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Execute E6 and write raw, processed and report artefacts."""
    config_path = Path(config_path).resolve()
    config = load_config(config_path)
    experiment = config["experiment"]
    iterations = int(iterations if iterations is not None else experiment["iterations"])
    warmup_iterations = int(
        warmup_iterations if warmup_iterations is not None else experiment["warmup_iterations"]
    )
    batch_size = int(batch_size if batch_size is not None else experiment["batch_size"])
    negative_trials = int(
        negative_trials if negative_trials is not None else experiment["negative_trials"]
    )
    if iterations < 1 or warmup_iterations < 0 or batch_size < 1 or negative_trials < 1:
        raise ValueError("invalid iteration, warm-up, batch or negative-trial count")
    if batch_size > iterations:
        raise ValueError("batch_size must not exceed iterations")

    run_start = datetime.now(timezone.utc)
    run_id = make_run_id(run_start)
    environment = collect_environment()
    backend = pqc.backend_info()
    enabled_signatures = set(pqc.enabled_signature_algorithms())
    enabled_kems = set(pqc.enabled_kem_algorithms())

    descriptor_config = config["descriptor"]
    kem_algorithm = str(descriptor_config["kem_algorithm"])
    if kem_algorithm not in enabled_kems:
        raise RuntimeError(
            f"Descriptor requires {kem_algorithm}, but it is not enabled in liboqs. "
            f"Enabled KEMs: {sorted(enabled_kems)}"
        )

    availability, details_by_parameter_set = availability_rows(
        config=config,
        run_id=run_id,
        backend=backend,
        enabled_signatures=enabled_signatures,
    )
    availability_path = repo_root / "results" / "raw" / "E6_availability.csv"
    append_csv(availability_path, AVAILABILITY_FIELDS, availability)
    requested_parameter_sets = list(config["signature"]["parameter_sets"])
    executed_parameter_sets = list(details_by_parameter_set)
    if not executed_parameter_sets:
        raise RuntimeError(
            "No configured ML-DSA parameter set is available with the expected "
            "FIPS 204 object sizes. See results/raw/E6_availability.csv."
        )

    # A real ML-KEM public key is generated for the descriptor hash. The KEM
    # secret key is never exported, logged or retained after this block.
    with pqc.MlKem(kem_algorithm) as kem:
        kem_public_key = kem.generate_keypair()
    kem_public_key_sha256 = hash_kem_public_key(kem_public_key)

    raw_path = repo_root / "results" / "raw" / "E6_mldsa.csv"
    warmup_path = repo_root / "results" / "raw" / "E6_warmup.csv"
    descriptors_path = repo_root / "results" / "raw" / "E6_descriptors.csv"
    verification_path = repo_root / "results" / "raw" / "E6_verification_tests.csv"
    for path in (raw_path, warmup_path, descriptors_path, verification_path):
        ensure_directory(path.parent)

    descriptor_records: dict[str, dict[str, Any]] = {}
    all_measured_rows: list[dict[str, Any]] = []
    all_verification_rows: list[dict[str, Any]] = []
    security_check_passed = True

    disable_gc = bool(experiment.get("gc_disable_during_timing", True))
    if disable_gc:
        gc.collect()
        gc.disable()
    try:
        for parameter_set in executed_parameter_sets:
            details = details_by_parameter_set[parameter_set]
            descriptor = build_descriptor(
                config, parameter_set, kem_public_key_sha256, run_start
            )
            descriptor_bytes = descriptor.canonical_bytes()

            # Step 4-7: generate a key, sign the descriptor, verify the original.
            with pqc.MlDsaSigner(parameter_set) as signer, pqc.MlDsaVerifier(
                parameter_set
            ) as verifier:
                public_key = signer.generate_keypair()
                signature = signer.sign(descriptor_bytes)
                verification = verifier.verify(descriptor_bytes, signature, public_key)
            record = _descriptor_record(
                run_id=run_id,
                parameter_set=parameter_set,
                descriptor=descriptor,
                public_key=public_key,
                signature=signature,
                verification=verification,
            )
            descriptor_records[parameter_set] = record
            append_csv(descriptors_path, DESCRIPTOR_FIELDS, [record])
            if not verification.accepted:
                security_check_passed = False

            measured_rows: list[dict[str, Any]] = []
            warmup_rows: list[dict[str, Any]] = []

            # Warm-up and measured key generation.
            with pqc.MlDsaSigner(parameter_set) as signer:
                keygen_measured, keygen_warmup = run_keygen_loop(
                    signer,
                    run_id=run_id,
                    environment=environment,
                    backend=backend,
                    details=details,
                    message_bytes=len(descriptor_bytes),
                    message_sha256=_safe_hash(descriptor_bytes),
                    iterations=iterations,
                    warmup_iterations=warmup_iterations,
                    batch_size=batch_size,
                    gc_disabled=disable_gc,
                )
                measured_rows.extend(keygen_measured)
                warmup_rows.extend(keygen_warmup)

                # Timed signing uses a fresh key generated outside the timer.
                signing_public_key = signer.generate_keypair()
                sign_measured, sign_warmup, _ = run_sign_loop(
                    signer,
                    descriptor_bytes=descriptor_bytes,
                    public_key=signing_public_key,
                    run_id=run_id,
                    environment=environment,
                    backend=backend,
                    details=details,
                    iterations=iterations,
                    warmup_iterations=warmup_iterations,
                    batch_size=batch_size,
                    gc_disabled=disable_gc,
                )
                measured_rows.extend(sign_measured)
                warmup_rows.extend(sign_warmup)

                # Verification uses signatures generated after the timed sign
                # loop, so the signature set is not coupled to it.
                verify_public_key = signer.generate_keypair()
                verification_signatures = [
                    signer.sign(descriptor_bytes) for _ in range(iterations)
                ]

            with pqc.MlDsaVerifier(parameter_set) as verifier:
                verify_measured, verify_warmup = run_verify_loop(
                    verifier,
                    descriptor_bytes=descriptor_bytes,
                    public_key=verify_public_key,
                    signatures=verification_signatures,
                    run_id=run_id,
                    environment=environment,
                    backend=backend,
                    details=details,
                    iterations=iterations,
                    warmup_iterations=warmup_iterations,
                    batch_size=batch_size,
                    gc_disabled=disable_gc,
                )
                measured_rows.extend(verify_measured)
                warmup_rows.extend(verify_warmup)

            append_csv(raw_path, BENCHMARK_FIELDS, measured_rows)
            append_csv(warmup_path, BENCHMARK_FIELDS, warmup_rows)
            all_measured_rows.extend(measured_rows)

            # Steps 7-8: negative verification tests on a fresh key pair.
            with pqc.MlDsaSigner(parameter_set) as signer, pqc.MlDsaVerifier(
                parameter_set
            ) as verifier, pqc.MlDsaSigner(parameter_set) as unrelated_signer:
                case_public_key = signer.generate_keypair()
                unrelated_public_key = unrelated_signer.generate_keypair()
                verification_rows, parameter_passed = run_verification_cases(
                    signer=signer,
                    verifier=verifier,
                    descriptor=descriptor,
                    public_key=case_public_key,
                    unrelated_public_key=unrelated_public_key,
                    parameter_set=parameter_set,
                    run_id=run_id,
                    trials=negative_trials,
                    seed=int(experiment.get("random_seed", 0))
                    + sum(ord(character) for character in parameter_set),
                    gc_disabled=disable_gc,
                )
                all_verification_rows.extend(verification_rows)
                append_csv(verification_path, VERIFICATION_FIELDS, verification_rows)
                if not parameter_passed:
                    security_check_passed = False
    finally:
        if disable_gc:
            gc.enable()

    # Aggregate verification summary for the manifest and report.
    passed_count = sum(1 for row in all_verification_rows if bool(row["passed"]))
    total_verification = len(all_verification_rows)
    failed_benchmark_rows = [
        row for row in all_measured_rows if not bool(row.get("success"))
    ]
    security_check_passed = security_check_passed and passed_count == total_verification

    if not security_check_passed:
        status = "SECURITY_CHECK_FAILED"
    elif failed_benchmark_rows:
        status = "COMPLETED_WITH_FAILURES"
    elif len(executed_parameter_sets) == len(requested_parameter_sets):
        status = "COMPLETED"
    else:
        status = "COMPLETED_WITH_UNAVAILABLE_ALGORITHMS"

    finished_at = datetime.now(timezone.utc)
    manifest = {
        "schema_version": "1.0",
        "experiment_id": EXPERIMENT_ID,
        "run_id": run_id,
        "status": status,
        "started_at_utc": run_start.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "finished_at_utc": finished_at.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "duration_seconds": round((finished_at - run_start).total_seconds(), 3),
        "config_path": _relative(config_path, repo_root),
        "config_sha256": sha256_file(config_path),
        "config_snapshot": config,
        "command": sys.argv,
        "iterations": iterations,
        "warmup_iterations": warmup_iterations,
        "batch_size": batch_size,
        "negative_trials": negative_trials,
        "timer": TIMER_NAME,
        "gc_disabled_during_timing": disable_gc,
        "parameter_sets_requested": requested_parameter_sets,
        "parameter_sets_executed": executed_parameter_sets,
        "availability": availability,
        "environment": environment,
        "backend": backend,
        "descriptor_common": {
            "protocol": descriptor_config["protocol"],
            "protocol_version": descriptor_config["protocol_version"],
            "descriptor_type": descriptor_config["descriptor_type"],
            "server_identity": descriptor_config["server_identity"],
            "kem_algorithm": kem_algorithm,
            "kem_public_key_bytes": len(kem_public_key),
            "kem_public_key_sha256": kem_public_key_sha256,
            "validity_days": descriptor_config["validity_days"],
        },
        "descriptors": descriptor_records,
        "verification": {
            "total_trials": total_verification,
            "passed_trials": passed_count,
            "failed_trials": total_verification - passed_count,
            "security_check_passed": security_check_passed,
        },
        "benchmark_failure_count": len(failed_benchmark_rows),
        "code_sha256": {
            "e6.py": sha256_file(Path(__file__)),
            "pqc.py": sha256_file(REPO_ROOT / "src" / "qpriv_zta" / "crypto" / "pqc.py"),
            "canonical.py": sha256_file(REPO_ROOT / "src" / "qpriv_zta" / "canonical.py"),
            "config": sha256_file(config_path),
        },
        "outputs": {
            "raw": _relative(raw_path, repo_root),
            "warmup": _relative(warmup_path, repo_root),
            "descriptors": _relative(descriptors_path, repo_root),
            "verification_tests": _relative(verification_path, repo_root),
            "availability": _relative(availability_path, repo_root),
        },
        "notes": (
            "No private keys, KEM secret keys, raw signatures or secret material "
            "are recorded. Timings cover the Python-visible liboqs call."
        ),
    }
    run_manifest_path, latest_manifest_path = write_manifest(manifest, repo_root)

    from qpriv_zta.experiments import e6_analysis

    analysis = e6_analysis.analyze_run(
        repo_root=repo_root,
        raw_path=raw_path,
        verification_path=verification_path,
        descriptors_path=descriptors_path,
        manifest_path=run_manifest_path,
        processed_dir=repo_root / config["paths"]["results_processed"],
        figures_dir=repo_root / config["paths"]["figures"],
        report_path=repo_root / config["paths"]["report"],
        run_id=run_id,
    )
    return {
        "run_id": run_id,
        "status": status,
        "manifest_path": run_manifest_path,
        "latest_manifest_path": latest_manifest_path,
        "analysis": analysis,
        "iterations": iterations,
        "warmup_iterations": warmup_iterations,
        "negative_trials": negative_trials,
        "parameter_sets_executed": executed_parameter_sets,
    }
