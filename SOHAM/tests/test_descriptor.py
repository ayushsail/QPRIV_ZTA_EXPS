"""Tests for the E6 descriptor builder, tampering helpers and verification matrix."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from qpriv_zta.canonical import descriptor_field_names, hash_kem_public_key
from qpriv_zta.experiments.e6 import (
    _case_inputs,
    build_descriptor,
    load_config,
    tamper_descriptor,
    verification_cases,
)

RUN_START = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
KEM_HASH = "cd" * 32


@pytest.fixture(scope="module")
def config() -> dict:
    return load_config()


@pytest.fixture(scope="module")
def descriptor(config: dict):
    return build_descriptor(config, "ML-DSA-65", KEM_HASH, RUN_START)


def test_build_descriptor_contains_required_protocol_fields(config: dict, descriptor) -> None:
    assert descriptor.protocol == "QPriv-ZTA"
    assert descriptor.protocol_version == "1.0"
    assert descriptor.descriptor_type == "PQC-AUTH-DESCRIPTOR"
    assert descriptor.server_identity == "zta-pdp://qpriv.example"
    assert descriptor.kem_algorithm == "ML-KEM-768"
    assert descriptor.kem_public_key_sha256 == KEM_HASH
    assert descriptor.signature_algorithm == "ML-DSA-65"
    assert descriptor.not_before == "2026-12-04T12:00:00Z"
    assert descriptor.not_after == "2026-12-11T12:00:00Z"
    assert descriptor.session_id
    assert descriptor.challenge_id
    assert descriptor.session_id != descriptor.challenge_id
    assert "ml-dsa-65" in descriptor.key_id
    assert descriptor.canonical_bytes()


def test_build_descriptor_uses_kem_public_key_hash() -> None:
    public_key = b"ml-kem-public-key-material"
    expected = hash_kem_public_key(public_key)
    config = load_config()
    descriptor = build_descriptor(config, "ML-DSA-44", expected, RUN_START)
    assert descriptor.kem_public_key_sha256 == expected


@pytest.mark.parametrize("field_name", descriptor_field_names())
def test_tamper_descriptor_changes_exactly_one_field(descriptor, field_name: str) -> None:
    tampered = tamper_descriptor(descriptor, field_name)
    assert getattr(tampered, field_name) != getattr(descriptor, field_name)
    assert tampered.canonical_bytes() != descriptor.canonical_bytes()
    for other in descriptor_field_names():
        if other == field_name:
            continue
        assert getattr(tampered, other) == getattr(descriptor, other)
    # The tampered descriptor must still be a structurally valid descriptor.
    assert tampered.not_after > tampered.not_before


def test_tamper_descriptor_rejects_unknown_field(descriptor) -> None:
    with pytest.raises(ValueError):
        tamper_descriptor(descriptor, "no_such_field")


def test_verification_case_ids_are_unique_and_ordered() -> None:
    cases = verification_cases()
    ids = [case.case_id for case in cases]
    assert len(ids) == len(set(ids))
    assert ids[0] == "P01_valid"
    numbered = [int(case_id[1:3]) for case_id in ids[1:]]
    assert numbered == list(range(1, len(numbered) + 1))
    assert len(cases) == 1 + len(descriptor_field_names()) + 8


def test_verification_matrix_covers_required_negative_cases() -> None:
    cases = verification_cases()
    positive = [case for case in cases if case.expected_accept]
    negative = [case for case in cases if not case.expected_accept]
    assert len(positive) == 1
    assert positive[0].kind == "valid"
    kinds = {case.kind for case in negative}
    assert {
        "descriptor_field",
        "descriptor_raw_byte",
        "signature_bitflip",
        "signature_truncated",
        "signature_appended",
        "unrelated_key",
        "empty_signature",
        "empty_message",
        "truncated_public_key",
    } <= kinds
    field_cases = {case.field_name for case in negative if case.kind == "descriptor_field"}
    assert field_cases == set(descriptor_field_names())


def test_case_inputs_leave_valid_case_untouched(descriptor) -> None:
    import random

    case = verification_cases()[0]
    message = descriptor.canonical_bytes()
    signature = b"signature"
    public_key = b"public-key"
    inputs = _case_inputs(case, descriptor, signature, public_key, b"other-key", random.Random(1))
    assert inputs == (message, signature, public_key, "")


@pytest.mark.parametrize("case", [case for case in verification_cases() if not case.expected_accept])
def test_negative_cases_change_message_signature_or_key(descriptor, case) -> None:
    import random

    message = descriptor.canonical_bytes()
    signature = b"signature-bytes"
    public_key = b"public-key-bytes"
    unrelated = b"unrelated-key-bytes"
    candidate_message, candidate_signature, candidate_key, note = _case_inputs(
        case, descriptor, signature, public_key, unrelated, random.Random(7)
    )
    assert note
    assert (
        candidate_message != message
        or candidate_signature != signature
        or candidate_key != public_key
    )
    if case.kind == "unrelated_key":
        assert candidate_key == unrelated


def test_tampered_signature_algorithm_descriptor_is_structurally_valid(descriptor) -> None:
    tampered = replace(descriptor, signature_algorithm="ML-DSA-87")
    assert tampered.canonical_bytes() != descriptor.canonical_bytes()
