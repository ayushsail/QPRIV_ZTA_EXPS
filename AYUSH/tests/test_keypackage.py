"""P2 tests for the canonical signed key package."""

import pytest

from e11_fixtures import (
    DEFAULT_RESOURCE,
    FROZEN_NOW,
    SERVER_A_ID,
    server_a_signing_keypair,
    server_b_signing_keypair,
)
from qpriv_zta import canonical
from qpriv_zta.crypto import (
    CryptoError,
    generate_kem_keypair,
    kem_key_id,
    signature_key_id,
    verify_signature,
)
from qpriv_zta.errors import ProtocolRejection, Reason
from qpriv_zta.keypackage import (
    KEY_PACKAGE_DOMAIN,
    KEY_PACKAGE_SIGNING_CONTEXT,
    REQUIRED_FIELDS,
    SIGNED_KEY_PACKAGE_DOMAIN,
    KeyPackage,
    SignedKeyPackage,
    sign_key_package,
    signing_key_id_for,
    verify_key_package_signature,
)

SESSION_ID = bytes(range(32))
NONCE = bytes(reversed(range(32)))


def sample_package(**overrides) -> tuple[KeyPackage, object]:
    signing_keypair = server_a_signing_keypair()
    kem_keypair = generate_kem_keypair(bytes(range(64)))
    fields = {
        "server_id": SERVER_A_ID,
        "signing_key_id": signature_key_id(signing_keypair.public_key),
        "session_id": SESSION_ID,
        "client_nonce": NONCE,
        "resource": DEFAULT_RESOURCE,
        "protocol_version": 1,
        "kem_algorithm": "ML-KEM-768",
        "sig_algorithm": "ML-DSA-65",
        "kem_public_key": kem_keypair.public_key,
        "key_id": kem_key_id(kem_keypair.public_key),
        "not_before": FROZEN_NOW,
        "not_after": FROZEN_NOW + 60,
        "epoch": 0,
    }
    fields.update(overrides)
    return KeyPackage.from_fields(fields), signing_keypair


def test_required_field_set_is_exact():
    package, _ = sample_package()
    assert set(package.to_fields()) == REQUIRED_FIELDS
    assert len(REQUIRED_FIELDS) == 13


def test_package_roundtrip_is_byte_stable():
    package, _ = sample_package()
    encoded = package.encode()
    decoded = KeyPackage.decode(encoded)
    assert decoded == package
    assert decoded.encode() == encoded
    assert encoded[: len(canonical.MAGIC)] == canonical.MAGIC


def test_key_id_matches_kem_public_key():
    package, _ = sample_package()
    assert package.has_consistent_key_id()
    assert package.key_id == kem_key_id(package.kem_public_key)

    changed = KeyPackage.from_fields(
        {**package.to_fields(), "key_id": b"\x11" * 32}
    )
    assert not changed.has_consistent_key_id()


def test_signing_key_id_helper():
    keypair = server_a_signing_keypair()
    assert signing_key_id_for(keypair) == signature_key_id(
        keypair.public_key
    )


def test_signed_package_roundtrip_and_verification():
    package, signing_keypair = sample_package()
    signed = sign_key_package(signing_keypair, package)
    encoded = signed.encode()
    decoded = SignedKeyPackage.decode(encoded)

    assert decoded.package_bytes == package.encode()
    assert decoded.signature == signed.signature
    assert verify_key_package_signature(
        signing_keypair.public_key, decoded
    )


def test_signature_rejected_under_wrong_pinned_key():
    package, signing_keypair = sample_package()
    signed = sign_key_package(signing_keypair, package)
    other_keypair = server_b_signing_keypair()
    assert not verify_key_package_signature(
        other_keypair.public_key, signed
    )


def test_signature_covers_mlkem_public_key_bytes():
    package, signing_keypair = sample_package()
    signed = sign_key_package(signing_keypair, package)

    replacement = generate_kem_keypair(bytes(reversed(range(64))))
    mutated_package = KeyPackage.from_fields(
        {
            **package.to_fields(),
            "kem_public_key": replacement.public_key,
            "key_id": kem_key_id(replacement.public_key),
        }
    )
    mutated = SignedKeyPackage(
        package_bytes=mutated_package.encode(),
        signature=signed.signature,  # original signature retained
    )
    assert not verify_key_package_signature(
        signing_keypair.public_key, mutated
    )


def test_modified_envelope_signature_rejected():
    package, signing_keypair = sample_package()
    signed = sign_key_package(signing_keypair, package)
    tampered = bytearray(signed.signature)
    tampered[len(tampered) // 2] ^= 0x01
    bad = SignedKeyPackage(
        package_bytes=signed.package_bytes, signature=bytes(tampered)
    )
    assert not verify_key_package_signature(
        signing_keypair.public_key, bad
    )


def test_dedicated_context_is_required():
    package, signing_keypair = sample_package()
    signed = sign_key_package(signing_keypair, package)
    assert verify_signature(
        signing_keypair.public_key,
        signed.signature,
        signed.package_bytes,
        context=KEY_PACKAGE_SIGNING_CONTEXT,
    )
    assert not verify_signature(
        signing_keypair.public_key,
        signed.signature,
        signed.package_bytes,
        context=None,
    )
    assert not verify_signature(
        signing_keypair.public_key,
        signed.signature,
        signed.package_bytes,
        context=b"wrong-context",
    )


def test_context_length_is_bounded():
    _, signing_keypair = sample_package()
    with pytest.raises(CryptoError, match="context"):
        from qpriv_zta.crypto import sign

        sign(signing_keypair, b"message", context=b"x" * 256)


def test_missing_field_rejected():
    package, _ = sample_package()
    fields = package.to_fields()
    del fields["epoch"]
    with pytest.raises(ProtocolRejection) as exc_info:
        KeyPackage.from_fields(fields)
    assert exc_info.value.reason == str(Reason.FIELD_SET_MISMATCH)


def test_extra_field_rejected():
    package, _ = sample_package()
    fields = package.to_fields()
    fields["unexpected"] = b"x"
    with pytest.raises(ProtocolRejection) as exc_info:
        KeyPackage.from_fields(fields)
    assert exc_info.value.reason == str(Reason.FIELD_SET_MISMATCH)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("server_id", b"server-a"),
        ("protocol_version", True),
        ("kem_public_key", "not-bytes"),
    ],
)
def test_wrong_field_types_rejected(name, value):
    package, _ = sample_package()
    fields = package.to_fields()
    fields[name] = value
    with pytest.raises(ProtocolRejection) as exc_info:
        KeyPackage.from_fields(fields)
    assert exc_info.value.reason == str(Reason.FIELD_TYPE_MISMATCH)


def test_malformed_package_encoding_rejected():
    with pytest.raises(ProtocolRejection) as exc_info:
        KeyPackage.decode(b"not-a-canonical-package")
    assert exc_info.value.reason == str(Reason.MALFORMED_ENCODING)


def test_package_with_wrong_domain_rejected():
    package, _ = sample_package()
    blob = canonical.encode(
        "qpriv-zta/e11/other-structure", package.to_fields()
    )
    with pytest.raises(ProtocolRejection) as exc_info:
        KeyPackage.decode(blob)
    assert exc_info.value.reason == str(Reason.MALFORMED_ENCODING)


def test_envelope_roundtrip():
    package, signing_keypair = sample_package()
    signed = sign_key_package(signing_keypair, package)
    blob = signed.encode()
    assert blob[: len(canonical.MAGIC)] == canonical.MAGIC
    assert SignedKeyPackage.decode(blob) == signed


def test_envelope_extra_field_rejected():
    package, signing_keypair = sample_package()
    signed = sign_key_package(signing_keypair, package)
    blob = canonical.encode(
        SIGNED_KEY_PACKAGE_DOMAIN,
        {
            "package": signed.package_bytes,
            "signature": signed.signature,
            "extra": b"x",
        },
    )
    with pytest.raises(ProtocolRejection) as exc_info:
        SignedKeyPackage.decode(blob)
    assert exc_info.value.reason == str(Reason.FIELD_SET_MISMATCH)


def test_envelope_wrong_types_rejected():
    blob = canonical.encode(
        SIGNED_KEY_PACKAGE_DOMAIN,
        {"package": 1, "signature": b""},
    )
    with pytest.raises(ProtocolRejection) as exc_info:
        SignedKeyPackage.decode(blob)
    assert exc_info.value.reason == str(Reason.FIELD_TYPE_MISMATCH)


def test_envelope_malformed_encoding_rejected():
    with pytest.raises(ProtocolRejection) as exc_info:
        SignedKeyPackage.decode(b"\x00")
    assert exc_info.value.reason == str(Reason.MALFORMED_ENCODING)


def test_wrong_signature_length_fails_closed():
    package, signing_keypair = sample_package()
    signed = sign_key_package(signing_keypair, package)
    short = SignedKeyPackage(
        package_bytes=signed.package_bytes,
        signature=signed.signature[:-1],
    )
    assert not verify_key_package_signature(
        signing_keypair.public_key, short
    )


def test_package_domain_constant_matches_decode():
    package, _ = sample_package()
    assert KeyPackage.decode(
        canonical.encode(KEY_PACKAGE_DOMAIN, package.to_fields())
    ) == package
