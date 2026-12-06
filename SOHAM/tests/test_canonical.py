"""Tests for canonical descriptor encoding and hashing."""

from __future__ import annotations

import hashlib
import json
from datetime import timezone

import pytest

from qpriv_zta.canonical import (
    DESCRIPTOR_DOMAIN,
    KEM_PUBLIC_KEY_DOMAIN,
    ProtocolDescriptor,
    descriptor_field_names,
    domain_hash_hex,
    hash_kem_public_key,
    parse_iso8601,
    sha256_hex,
)


def make_descriptor(**overrides: object) -> ProtocolDescriptor:
    values: dict[str, object] = {
        "protocol": "QPriv-ZTA",
        "protocol_version": "1.0",
        "descriptor_type": "PQC-AUTH-DESCRIPTOR",
        "server_identity": "zta-pdp://qpriv.example",
        "kem_algorithm": "ML-KEM-768",
        "kem_public_key_sha256": "ab" * 32,
        "key_id": "key-0001",
        "signature_algorithm": "ML-DSA-65",
        "not_before": "2026-12-04T00:00:00Z",
        "not_after": "2026-12-11T00:00:00Z",
        "session_id": "session-0001",
        "challenge_id": "challenge-0001",
    }
    values.update(overrides)
    return ProtocolDescriptor(**values)  # type: ignore[arg-type]


def test_canonical_json_is_sorted_and_compact() -> None:
    descriptor = make_descriptor()
    expected = json.dumps(
        descriptor.to_dict(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    assert descriptor.canonical_json() == expected
    keys = list(json.loads(descriptor.canonical_json()))
    assert keys == sorted(keys)


def test_canonical_bytes_are_domain_separated() -> None:
    descriptor = make_descriptor()
    payload = descriptor.canonical_json().encode("utf-8")
    assert descriptor.canonical_bytes() == DESCRIPTOR_DOMAIN + payload
    assert descriptor.canonical_bytes().startswith(b"QPZTA/v1/descriptor\x00")


def test_digest_changes_when_any_field_changes() -> None:
    base = make_descriptor()
    replacements = {
        "kem_public_key_sha256": "cd" * 32,
        "not_before": "2026-12-04T00:00:01Z",
        "not_after": "2026-12-12T00:00:00Z",
    }
    seen = {base.digest_hex()}
    for field_name in descriptor_field_names():
        tampered = make_descriptor(
            **{field_name: replacements.get(field_name, "changed-value")}
        )
        digest = tampered.digest_hex()
        assert digest not in seen, field_name
        seen.add(digest)


def test_digest_matches_sha256_of_signed_bytes() -> None:
    descriptor = make_descriptor()
    expected = hashlib.sha256(descriptor.canonical_bytes()).hexdigest()
    assert descriptor.digest_hex() == expected


def test_kem_public_key_hash_is_domain_separated() -> None:
    public_key = bytes(range(64))
    expected = hashlib.sha256(KEM_PUBLIC_KEY_DOMAIN + public_key).hexdigest()
    assert hash_kem_public_key(public_key) == expected
    assert hash_kem_public_key(public_key) != sha256_hex(public_key)


def test_domain_hash_requires_nul_terminator() -> None:
    with pytest.raises(ValueError):
        domain_hash_hex(b"QPZTA/v1/no-terminator", b"data")


def test_empty_kem_public_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        hash_kem_public_key(b"")


@pytest.mark.parametrize(
    "timestamp, expected_utc",
    [
        ("2026-12-04T00:00:00Z", "2026-12-04T00:00:00+00:00"),
        ("2026-12-04T02:00:00+02:00", "2026-12-04T00:00:00+00:00"),
        ("2026-12-04T00:00:00", "2026-12-04T00:00:00+00:00"),
    ],
)
def test_parse_iso8601_normalises_to_utc(timestamp: str, expected_utc: str) -> None:
    parsed = parse_iso8601(timestamp)
    assert parsed.tzinfo == timezone.utc
    assert parsed.isoformat() == expected_utc


def test_parse_iso8601_rejects_invalid_values() -> None:
    with pytest.raises(ValueError):
        parse_iso8601("not-a-timestamp")
    with pytest.raises(ValueError):
        parse_iso8601("")


def test_invalid_kem_hash_is_rejected() -> None:
    with pytest.raises(ValueError):
        make_descriptor(kem_public_key_sha256="AB" * 32)
    with pytest.raises(ValueError):
        make_descriptor(kem_public_key_sha256="ab" * 31)


def test_invalid_validity_interval_is_rejected() -> None:
    with pytest.raises(ValueError):
        make_descriptor(not_after="2026-12-04T00:00:00Z")


def test_empty_field_is_rejected() -> None:
    with pytest.raises(ValueError):
        make_descriptor(server_identity="   ")


def test_field_names_are_declared_in_stable_order() -> None:
    assert descriptor_field_names() == (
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
    )
