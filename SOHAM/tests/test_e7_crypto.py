"""Tests for the frozen E7 BCH, Poseidon and vector construction."""

from __future__ import annotations

import pytest

from qpriv_zta.crypto.bch import BCH_63_18_21, hamming_distance, hamming_weight
from qpriv_zta.crypto.commitment import (
    DOMAIN_COMMIT,
    DOMAIN_CONTEXT,
    DOMAIN_HELPER,
    PROTOCOL_TAG,
    commitment,
    context_tag,
    enrollment_hashes,
    helper_hash,
)
from qpriv_zta.crypto.poseidon import FIELD_MODULUS, pack_bits, poseidon, split_256
from qpriv_zta.experiments.e7_vectors import generate_vectors


@pytest.fixture(scope="module")
def vectors():
    return generate_vectors(seed=20261204)


def test_frozen_bch_parameters() -> None:
    code = BCH_63_18_21
    assert (code.n, code.k, code.t) == (63, 18, 8)
    assert code.minimum_distance == 21
    assert code.designed_distance == 17
    assert code.primitive_polynomial == 0b1000011
    assert (
        code.generator_polynomial_bits
        == "1011110011000010110101001010011101001111010101"
    )
    assert len(code.generator_polynomial) - 1 == 45
    assert len(code.parity_check_matrix) == 45
    assert all(len(row) == 63 for row in code.parity_check_matrix)
    # Systematic H = [P^T | I_45].
    for index, row in enumerate(code.parity_check_matrix):
        assert row[code.k + index] == 1
        assert sum(row[code.k :]) == 1
    assert sorted({sum(row) for row in code.parity_check_matrix}) == [8, 10, 12, 14]


def test_exact_minimum_distance_is_21() -> None:
    assert BCH_63_18_21.minimum_distance_exhaustive() == 21


def test_encode_and_decode_at_the_correction_radius() -> None:
    code = BCH_63_18_21
    message = [(index * 7 + 3) % 2 for index in range(code.k)]
    codeword = code.encode(message)
    assert code.is_codeword(codeword)
    assert code.decode(codeword).status == "no-errors"

    eight_positions = [0, 5, 11, 19, 27, 38, 49, 60]
    received = list(codeword)
    for position in eight_positions:
        received[position] ^= 1
    decoded = code.decode(received)
    assert decoded.success
    assert decoded.codeword == codeword
    assert decoded.corrected_errors == 8
    assert hamming_distance(received, decoded.codeword) == 8

    nine_positions = eight_positions + [31]
    received = list(codeword)
    for position in nine_positions:
        received[position] ^= 1
    decoded = code.decode(received)
    assert not decoded.success
    assert hamming_weight([int(a) ^ int(b) for a, b in zip(received, codeword)]) == 9


def test_poseidon_matches_circomlib_vectors() -> None:
    assert poseidon([1, 2]) == (
        7853200120776062878684798364095072458815029376092732009249414926327459813530
    )
    assert poseidon([1, 2, 3, 4]) == (
        18821383157269793795438455681495246036402687001665670618754263018637548127333
    )
    for value in (0, 1, FIELD_MODULUS - 1):
        assert 0 <= poseidon([value]) < FIELD_MODULUS


def test_pack_bits_is_little_endian() -> None:
    assert pack_bits([1, 0, 1, 1]) == 0b1101
    assert pack_bits([0] * 63) == 0
    with pytest.raises(ValueError):
        pack_bits([0, 2])


def test_split_256_round_trip() -> None:
    value = (0x1234567890ABCDEF << 128) | 0xFEDCBA0987654321
    high, low = split_256(value)
    assert high == 0x1234567890ABCDEF
    assert low == 0xFEDCBA0987654321


def test_commitment_and_context_construction(vectors) -> None:
    case = next(case for case in vectors if case.case_id == "valid_enrolled")
    witness = case.witness
    expected_commitment = commitment(
        witness["codeword"], int(witness["secret_hi"]), int(witness["secret_lo"])
    )
    expected_helper = helper_hash(witness["helper_data"])
    expected_tag = context_tag(
        commitment_value=expected_commitment,
        helper_hash_value=expected_helper,
        nonce=int(witness["nonce"]),
        session_id=int(witness["session_id"]),
        resource_id=int(witness["resource_id"]),
        transcript_hi=int(witness["transcript_hi"]),
        transcript_lo=int(witness["transcript_lo"]),
        protocol_tag=PROTOCOL_TAG,
    )
    assert case.public.commitment == expected_commitment
    assert case.public.helper_hash == expected_helper
    assert case.public.context_tag == expected_tag
    assert case.public.protocol_tag == PROTOCOL_TAG


def test_vector_set_covers_all_negative_cases(vectors) -> None:
    assert len(vectors) == 10
    assert [case.case_id for case in vectors if case.expected_valid] == [
        "valid_enrolled",
        "valid_fresh_within_radius",
    ]
    invalid = {case.case_id: case for case in vectors if not case.expected_valid}
    assert set(invalid) == {
        "invalid_outside_radius",
        "invalid_codeword",
        "invalid_wrong_device_secret",
        "invalid_corrupted_helper_data",
        "invalid_modified_nonce",
        "invalid_modified_session",
        "invalid_modified_resource",
        "invalid_modified_transcript",
    }
    assert invalid["invalid_outside_radius"].metadata["error_weight"] == 9
    assert invalid["invalid_codeword"].metadata["codeword_valid"] is False
    assert invalid["invalid_wrong_device_secret"].metadata["secret_correct"] is False
    assert invalid["invalid_corrupted_helper_data"].metadata["helper_corrupted"] is True
    assert (
        invalid["invalid_modified_nonce"].public.context_tag
        == vectors[0].public.context_tag
    )


def test_public_signals_contain_no_private_witness(vectors) -> None:
    names = {
        "w_prime",
        "helper_data",
        "codeword",
        "secret_hi",
        "secret_lo",
        "e",
    }
    for case in vectors:
        public = case.public_json()
        assert len(public) == 9
        assert all(isinstance(value, str) and value.isdigit() for value in public)
        assert not names.intersection(case.public_dict())
        assert "w_prime" not in case.public_dict()
        assert "helper_data" not in case.public_dict()
        assert "codeword" not in case.public_dict()


def test_enrollment_hashes_are_deterministic(vectors) -> None:
    case = vectors[0]
    hashes = enrollment_hashes(
        codeword_bits=case.witness["codeword"],
        helper_bits=case.witness["helper_data"],
        secret_hi=int(case.witness["secret_hi"]),
        secret_lo=int(case.witness["secret_lo"]),
        nonce=int(case.witness["nonce"]),
        session_id=int(case.witness["session_id"]),
        resource_id=int(case.witness["resource_id"]),
        transcript_hi=int(case.witness["transcript_hi"]),
        transcript_lo=int(case.witness["transcript_lo"]),
    )
    assert hashes == case.public
    assert DOMAIN_COMMIT != DOMAIN_HELPER != DOMAIN_CONTEXT
