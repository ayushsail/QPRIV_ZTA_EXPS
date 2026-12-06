"""Tests for the local liboqs ML-DSA / ML-KEM adapter."""

from __future__ import annotations

from pathlib import Path

import pytest

from qpriv_zta.crypto import pqc

EXPECTED_SIZES = {
    "ML-DSA-44": {"public_key": 1312, "secret_key": 2560, "signature": 2420},
    "ML-DSA-65": {"public_key": 1952, "secret_key": 4032, "signature": 3309},
    "ML-DSA-87": {"public_key": 2592, "secret_key": 4896, "signature": 4627},
}
EXPECTED_LEVELS = {"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}


def test_local_liboqs_is_available() -> None:
    assert pqc.is_available()
    assert pqc.liboqs_version() == "0.16.0"
    assert pqc.liboqs_python_version() == "0.16.0.2"


def test_required_algorithms_are_enabled() -> None:
    pqc.require_algorithms()
    signatures = set(pqc.enabled_signature_algorithms())
    assert set(pqc.ML_DSA_PARAMETER_SETS) <= signatures
    assert "ML-KEM-768" in set(pqc.enabled_kem_algorithms())


def test_missing_liboqs_install_path_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(pqc.LibOqsUnavailableError):
        pqc.configure_liboqs(tmp_path)


@pytest.mark.parametrize("parameter_set", pqc.ML_DSA_PARAMETER_SETS)
def test_signature_details_match_fips_204(parameter_set: str) -> None:
    details = pqc.get_signature_details(parameter_set)
    expected = EXPECTED_SIZES[parameter_set]
    assert details.name == parameter_set
    assert details.version == "FIPS204"
    assert details.claimed_nist_level == EXPECTED_LEVELS[parameter_set]
    assert details.is_euf_cma is True
    assert details.public_key_bytes == expected["public_key"]
    assert details.secret_key_bytes == expected["secret_key"]
    assert details.signature_bytes == expected["signature"]


@pytest.mark.parametrize("parameter_set", pqc.ML_DSA_PARAMETER_SETS)
def test_sign_verify_roundtrip(parameter_set: str) -> None:
    message = b"QPZTA/v1/descriptor\x00integration-test"
    signer = pqc.MlDsaSigner(parameter_set)
    verifier = pqc.MlDsaVerifier(parameter_set)
    try:
        public_key = signer.generate_keypair()
        signature = signer.sign(message)
        assert len(public_key) == EXPECTED_SIZES[parameter_set]["public_key"]
        assert len(signature) == EXPECTED_SIZES[parameter_set]["signature"]
        result = verifier.verify(message, signature, public_key)
        assert result.accepted is True
        assert result.error_type is None
    finally:
        signer.close()
        verifier.close()


@pytest.mark.parametrize("parameter_set", pqc.ML_DSA_PARAMETER_SETS)
def test_modified_message_is_rejected(parameter_set: str) -> None:
    message = b"original descriptor bytes"
    signer = pqc.MlDsaSigner(parameter_set)
    verifier = pqc.MlDsaVerifier(parameter_set)
    try:
        public_key = signer.generate_keypair()
        signature = signer.sign(message)
        result = verifier.verify(message + b"-modified", signature, public_key)
        assert result.accepted is False
    finally:
        signer.close()
        verifier.close()


@pytest.mark.parametrize("parameter_set", pqc.ML_DSA_PARAMETER_SETS)
def test_modified_signature_is_rejected(parameter_set: str) -> None:
    message = b"original descriptor bytes"
    signer = pqc.MlDsaSigner(parameter_set)
    verifier = pqc.MlDsaVerifier(parameter_set)
    try:
        public_key = signer.generate_keypair()
        signature = signer.sign(message)
        modified = bytes([signature[0] ^ 0x01]) + signature[1:]
        result = verifier.verify(message, modified, public_key)
        assert result.accepted is False
    finally:
        signer.close()
        verifier.close()


@pytest.mark.parametrize("parameter_set", pqc.ML_DSA_PARAMETER_SETS)
def test_unrelated_signing_key_is_rejected(parameter_set: str) -> None:
    message = b"original descriptor bytes"
    signer = pqc.MlDsaSigner(parameter_set)
    unrelated = pqc.MlDsaSigner(parameter_set)
    verifier = pqc.MlDsaVerifier(parameter_set)
    try:
        signer.generate_keypair()
        unrelated_public_key = unrelated.generate_keypair()
        signature = signer.sign(message)
        result = verifier.verify(message, signature, unrelated_public_key)
        assert result.accepted is False
    finally:
        signer.close()
        unrelated.close()
        verifier.close()


def test_truncated_public_key_is_a_recorded_rejection() -> None:
    parameter_set = "ML-DSA-44"
    message = b"descriptor bytes"
    signer = pqc.MlDsaSigner(parameter_set)
    verifier = pqc.MlDsaVerifier(parameter_set)
    try:
        public_key = signer.generate_keypair()
        signature = signer.sign(message)
        result = verifier.verify(message, signature, public_key[:-1])
        assert result.accepted is False
        assert result.error_type == "ValueError"
    finally:
        signer.close()
        verifier.close()


def test_ml_kem_public_key_has_expected_size() -> None:
    with pqc.MlKem("ML-KEM-768") as kem:
        public_key = kem.generate_keypair()
    assert len(public_key) == 1184


def test_backend_info_records_provenance() -> None:
    info = pqc.backend_info()
    assert info["native_liboqs_version"] == "0.16.0"
    assert info["python_binding_version"] == "0.16.0.2"
    assert info["shared_library"].endswith("oqs.dll")
    assert len(info["shared_library_sha256"]) == 64
    assert set(pqc.ML_DSA_PARAMETER_SETS) <= set(info["enabled_signature_algorithms"])
    assert set(EXPECTED_SIZES) == set(info["signature_details"])


def test_non_ml_dsa_parameter_set_is_rejected() -> None:
    with pytest.raises(ValueError):
        pqc.MlDsaSigner("Falcon-512")
    with pytest.raises(ValueError):
        pqc.MlDsaVerifier("SPHINCS+-SHA2-128s-simple")
