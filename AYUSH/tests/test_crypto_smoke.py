"""Round-trip and rejection tests for the FIPS 203 / 204 wrappers.

These tests verify that the installed backend exposes the expected
standardized parameter sets with the expected sizes, that legitimate
operations agree, and that malformed or modified inputs fail closed.
"""

import hashlib

import pytest

from qpriv_zta.crypto import (
    KEM_ALGORITHM,
    KEM_CIPHERTEXT_BYTES,
    KEM_PUBLIC_KEY_BYTES,
    KEM_SECRET_KEY_SEED_BYTES,
    SHARED_SECRET_BYTES,
    SIG_ALGORITHM,
    SIGNATURE_BYTES,
    SIG_PUBLIC_KEY_BYTES,
    SIG_SECRET_KEY_SEED_BYTES,
    CryptoError,
    constant_time_equal,
    decapsulate,
    encapsulate,
    generate_kem_keypair,
    generate_sig_keypair,
    hkdf_sha256,
    hmac_sha256,
    kem_key_id,
    parse_kem_public_key,
    parse_sig_public_key,
    sha256,
    signature_key_id,
    sign,
    verify_signature,
)

KEM_SEED = bytes(range(64))
SIG_SEED = bytes(range(32))


def test_suite_identifiers():
    assert KEM_ALGORITHM == "ML-KEM-768"
    assert SIG_ALGORITHM == "ML-DSA-65"


def test_mlkem_roundtrip_and_sizes():
    keypair = generate_kem_keypair(KEM_SEED)
    assert len(keypair.public_key) == KEM_PUBLIC_KEY_BYTES

    result = encapsulate(keypair.public_key)
    assert len(result.ciphertext) == KEM_CIPHERTEXT_BYTES
    assert len(result.shared_secret) == SHARED_SECRET_BYTES
    assert decapsulate(keypair, result.ciphertext) == result.shared_secret


def test_mlkem_deterministic_keygen():
    first = generate_kem_keypair(KEM_SEED)
    second = generate_kem_keypair(KEM_SEED)
    assert first.public_key == second.public_key

    other = generate_kem_keypair(bytes(reversed(KEM_SEED)))
    assert other.public_key != first.public_key


def test_mlkem_tampered_ciphertext_yields_different_secret():
    # FIPS 203 decapsulation performs implicit rejection: a tampered
    # ciphertext of the correct length returns a pseudorandom secret rather
    # than raising. The client must never treat KEM output alone as
    # authenticated.
    keypair = generate_kem_keypair(KEM_SEED)
    result = encapsulate(keypair.public_key)

    tampered = bytearray(result.ciphertext)
    tampered[0] ^= 0x01
    recovered = decapsulate(keypair, bytes(tampered))
    assert len(recovered) == SHARED_SECRET_BYTES
    assert recovered != result.shared_secret


def test_mlkem_decapsulation_with_wrong_key_differs():
    keypair = generate_kem_keypair(KEM_SEED)
    wrong = generate_kem_keypair(bytes(reversed(KEM_SEED)))
    result = encapsulate(keypair.public_key)
    assert decapsulate(wrong, result.ciphertext) != result.shared_secret


def test_mlkem_rejects_wrong_ciphertext_length():
    keypair = generate_kem_keypair(KEM_SEED)
    with pytest.raises(CryptoError, match="ciphertext"):
        decapsulate(keypair, b"\x00" * (KEM_CIPHERTEXT_BYTES - 1))


@pytest.mark.parametrize("length", [0, KEM_PUBLIC_KEY_BYTES - 1, KEM_PUBLIC_KEY_BYTES + 1])
def test_mlkem_rejects_wrong_public_key_length(length):
    with pytest.raises(CryptoError, match="public key"):
        encapsulate(b"\x00" * length)


@pytest.mark.parametrize("length", [0, KEM_SECRET_KEY_SEED_BYTES - 1, KEM_SECRET_KEY_SEED_BYTES + 1])
def test_mlkem_rejects_wrong_seed_length(length):
    with pytest.raises(CryptoError, match="seed"):
        generate_kem_keypair(b"\x00" * length)


def test_mldsa_roundtrip_and_sizes():
    keypair = generate_sig_keypair(SIG_SEED)
    assert len(keypair.public_key) == SIG_PUBLIC_KEY_BYTES

    message = b"canonical E11 key package"
    signature = sign(keypair, message)
    assert len(signature) == SIGNATURE_BYTES
    assert verify_signature(keypair.public_key, signature, message) is True


def test_mldsa_deterministic_keygen():
    first = generate_sig_keypair(SIG_SEED)
    second = generate_sig_keypair(SIG_SEED)
    assert first.public_key == second.public_key

    other = generate_sig_keypair(bytes(reversed(SIG_SEED)))
    assert other.public_key != first.public_key


def test_mldsa_rejects_modified_message():
    keypair = generate_sig_keypair(SIG_SEED)
    signature = sign(keypair, b"original")
    assert verify_signature(keypair.public_key, signature, b"modified") is False


def test_mldsa_rejects_modified_signature():
    keypair = generate_sig_keypair(SIG_SEED)
    signature = bytearray(sign(keypair, b"message"))
    signature[len(signature) // 2] ^= 0x01
    assert (
        verify_signature(
            keypair.public_key, bytes(signature), b"message"
        )
        is False
    )


def test_mldsa_rejects_signature_from_another_key():
    signer = generate_sig_keypair(SIG_SEED)
    other = generate_sig_keypair(bytes(reversed(SIG_SEED)))
    signature = sign(signer, b"message")
    assert (
        verify_signature(other.public_key, signature, b"message") is False
    )


@pytest.mark.parametrize(
    ("public_key", "signature", "message"),
    [
        (b"", b"", b"message"),
        (b"\x00" * (SIG_PUBLIC_KEY_BYTES - 1), b"\x00" * SIGNATURE_BYTES, b"m"),
        (b"\x00" * SIG_PUBLIC_KEY_BYTES, b"\x00" * (SIGNATURE_BYTES - 1), b"m"),
        ("not-bytes", b"", b"m"),
        (b"\x00" * SIG_PUBLIC_KEY_BYTES, b"\x00" * SIGNATURE_BYTES, "text"),
    ],
)
def test_mldsa_malformed_inputs_fail_closed(public_key, signature, message):
    assert verify_signature(public_key, signature, message) is False


def test_sign_rejects_non_bytes_message():
    keypair = generate_sig_keypair(SIG_SEED)
    with pytest.raises(CryptoError, match="message"):
        sign(keypair, "text")  # type: ignore[arg-type]


def test_parse_wrappers_validate_lengths():
    with pytest.raises(CryptoError, match="public key"):
        parse_kem_public_key(b"\x00")
    with pytest.raises(CryptoError, match="public key"):
        parse_sig_public_key(b"\x00")


def test_key_ids_are_sha256_of_public_keys():
    kem = generate_kem_keypair(KEM_SEED)
    sig = generate_sig_keypair(SIG_SEED)
    assert kem_key_id(kem.public_key) == hashlib.sha256(
        kem.public_key
    ).digest()
    assert signature_key_id(sig.public_key) == hashlib.sha256(
        sig.public_key
    ).digest()
    assert len(kem_key_id(kem.public_key)) == 32
    assert len(signature_key_id(sig.public_key)) == 32


def test_private_material_is_not_in_repr():
    kem = generate_kem_keypair(KEM_SEED)
    sig = generate_sig_keypair(SIG_SEED)
    assert KEM_SEED.hex() not in repr(kem)
    assert SIG_SEED.hex() not in repr(sig)
    assert "public_key=<1184 bytes>" in repr(kem)
    assert "public_key=<1952 bytes>" in repr(sig)


def test_shared_secret_is_not_in_encapsulation_repr():
    keypair = generate_kem_keypair(KEM_SEED)
    result = encapsulate(keypair.public_key)
    text = repr(result)
    assert result.shared_secret.hex() not in text
    assert "shared_secret=<redacted>" in text


def test_hkdf_matches_rfc5869_test_case_1():
    okm = hkdf_sha256(
        ikm=bytes.fromhex("0b" * 22),
        salt=bytes.fromhex("000102030405060708090a0b0c"),
        info=bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
        length=42,
    )
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )


def test_hkdf_changes_with_each_input():
    base = dict(ikm=b"secret", salt=b"salt", info=b"info")
    baseline = hkdf_sha256(**base)
    assert hkdf_sha256(**{**base, "ikm": b"secret2"}) != baseline
    assert hkdf_sha256(**{**base, "salt": b"salt2"}) != baseline
    assert hkdf_sha256(**{**base, "info": b"info2"}) != baseline


@pytest.mark.parametrize("length", [0, -1, 255 * 32 + 1, True])
def test_hkdf_rejects_invalid_length(length):
    with pytest.raises(CryptoError, match="length"):
        hkdf_sha256(
            ikm=b"x", salt=b"s", info=b"i", length=length
        )


def test_hmac_matches_rfc4231_test_case_1():
    digest = hmac_sha256(key=b"\x0b" * 20, message=b"Hi There")
    assert digest.hex() == (
        "b0344c61d8db38535ca8afceaf0bf12b"
        "881dc200c9833da726e9376c2e32cff7"
    )


def test_sha256_matches_hashlib():
    assert sha256(b"abc") == hashlib.sha256(b"abc").digest()


def test_constant_time_equal():
    assert constant_time_equal(b"same", b"same") is True
    assert constant_time_equal(b"same", b"diff") is False
    assert constant_time_equal(b"", b"") is True
