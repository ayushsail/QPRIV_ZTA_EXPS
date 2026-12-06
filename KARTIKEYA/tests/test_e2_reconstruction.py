"""Code-offset reconstruction and helper-data tests for E2."""

from __future__ import annotations

import itertools

import numpy as np
import pytest

from src.fuzzy.bch_encoder import BCHCode, BCHConfig
from src.fuzzy.helper_data import HelperRecord, make_helper_record
from src.fuzzy.quantizer import QuantizerSpec, fit_quantizer
from src.fuzzy.reconstruction import reconstruct_batch


@pytest.fixture(scope="module")
def code16() -> BCHCode:
    return BCHCode(BCHConfig("BCH_31_16_t3", 16))


@pytest.fixture(scope="module")
def code26() -> BCHCode:
    return BCHCode(BCHConfig("BCH_31_26_t1", 26))


def _codeword(code: BCHCode, message: list[int] | None = None) -> np.ndarray:
    if message is None:
        message = [0] * code.k
    return code.encode(np.asarray(message, dtype=np.uint8))


def test_helper_data_is_xor_and_hides_codeword(code16: BCHCode) -> None:
    template = np.array([1, 0] * 15 + [1], dtype=np.uint8)
    codeword = _codeword(code16)
    helper = make_helper_record(
        template,
        codeword,
        user_id="U001",
        bch_name=code16.config.name,
        quantizer_name="median_ge_tie1",
    )
    assert np.array_equal(helper.parity_bits, template ^ codeword)
    assert "codeword" not in helper.__dict__
    public = helper.to_public_dict()
    assert "parity_bits" not in public
    assert "codeword" not in public
    assert public["n_bits"] == 31


def test_helper_length_mismatch_is_rejected(code16: BCHCode) -> None:
    with pytest.raises(ValueError):
        make_helper_record(
            np.zeros(30, dtype=np.uint8),
            _codeword(code16),
            user_id="U001",
            bch_name=code16.config.name,
            quantizer_name="median_ge_tie1",
        )


def test_exact_enrolment_template_reconstructs(code16: BCHCode) -> None:
    X = np.random.default_rng(4).normal(size=(40, 31))
    quantizer = fit_quantizer(X, QuantizerSpec("median_ge_tie1", "ge", 1))
    template = quantizer.template
    rng = np.random.default_rng(8)
    message = rng.integers(0, 2, size=code16.k, dtype=np.uint8)
    codeword = code16.encode(message)
    helper = make_helper_record(
        template,
        codeword,
        user_id="U001",
        bch_name=code16.config.name,
        quantizer_name="median_ge_tie1",
    )
    batch = reconstruct_batch(
        code16, helper, template.reshape(1, -1), template, codeword
    )
    assert batch.n_attempts == 1
    assert batch.n_success == 1
    assert batch.errors.tolist() == [0]
    assert batch.status.tolist() == ["corrected"]


def test_correction_within_t_reconstructs(code16: BCHCode) -> None:
    rng = np.random.default_rng(12)
    template = np.zeros(31, dtype=np.uint8)
    codeword = _codeword(code16, [1] * code16.k)
    helper = make_helper_record(
        template,
        codeword,
        user_id="U001",
        bch_name=code16.config.name,
        quantizer_name="median_ge_tie1",
    )
    fresh = np.tile(template, (20, 1))
    for row in range(fresh.shape[0]):
        positions = rng.choice(31, size=code16.t, replace=False)
        fresh[row, positions] ^= 1
    batch = reconstruct_batch(code16, helper, fresh, template, codeword)
    assert np.all(batch.success)
    assert np.all(batch.errors == code16.t)
    assert batch.n_miscorrections == 0


def test_success_requires_exact_codeword_not_status(code26: BCHCode) -> None:
    """A weight-2 error can decode to a different codeword; must not succeed."""
    singles = np.eye(31, dtype=np.uint8)
    single_syndromes = code26.syndromes(singles)
    pairs = list(itertools.combinations(range(31), 2))
    pair_matrix = np.zeros((len(pairs), 31), dtype=np.uint8)
    for row, (i, j) in enumerate(pairs):
        pair_matrix[row, i] = 1
        pair_matrix[row, j] = 1
    pair_syndromes = code26.syndromes(pair_matrix)
    matches = np.where(np.isin(pair_syndromes, single_syndromes))[0]
    assert matches.size > 0, "expected a miscorrection pattern for d=3 code"
    pattern = pair_matrix[matches[0]]

    template = np.zeros(31, dtype=np.uint8)
    codeword = _codeword(code26)
    helper = make_helper_record(
        template,
        codeword,
        user_id="U001",
        bch_name=code26.config.name,
        quantizer_name="median_ge_tie1",
    )
    batch = reconstruct_batch(
        code26, helper, pattern.reshape(1, -1), template, codeword
    )
    # The decoder reports a successful correction (errors == 1) but returned
    # a different valid codeword, so exact-codeword success must be False.
    assert batch.errors.tolist() == [1]
    assert batch.status.tolist() == ["corrected"]
    assert batch.success.tolist() == [False]
    assert batch.n_miscorrections == 1


def test_helper_corruption_within_t_is_corrected(code16: BCHCode) -> None:
    template = np.zeros(31, dtype=np.uint8)
    codeword = _codeword(code16, [0] * code16.k)
    helper = make_helper_record(
        template,
        codeword,
        user_id="U001",
        bch_name=code16.config.name,
        quantizer_name="median_ge_tie1",
    )
    corrupt = helper.parity_bits.copy()
    corrupt[3] ^= 1
    corrupted = HelperRecord(
        user_id=helper.user_id,
        bch_name=helper.bch_name,
        quantizer_name=helper.quantizer_name,
        parity_bits=corrupt,
    )
    batch = reconstruct_batch(
        code16, corrupted, template.reshape(1, -1), template, codeword
    )
    assert batch.success.tolist() == [True]
    assert batch.errors.tolist() == [1]


def test_helper_corruption_beyond_t_fails(code16: BCHCode) -> None:
    template = np.zeros(31, dtype=np.uint8)
    codeword = _codeword(code16, [0] * code16.k)
    helper = make_helper_record(
        template,
        codeword,
        user_id="U001",
        bch_name=code16.config.name,
        quantizer_name="median_ge_tie1",
    )
    corrupt = helper.parity_bits.copy()
    corrupt[[0, 5, 11, 20]] ^= 1
    corrupted = HelperRecord(
        user_id=helper.user_id,
        bch_name=helper.bch_name,
        quantizer_name=helper.quantizer_name,
        parity_bits=corrupt,
    )
    batch = reconstruct_batch(
        code16, corrupted, template.reshape(1, -1), template, codeword
    )
    assert batch.success.tolist() == [False]


def test_rejects_wrong_helper_configuration(code16: BCHCode) -> None:
    template = np.zeros(31, dtype=np.uint8)
    codeword = _codeword(code16)
    helper = make_helper_record(
        template,
        codeword,
        user_id="U001",
        bch_name="BCH_31_26_t1",
        quantizer_name="median_ge_tie1",
    )
    with pytest.raises(ValueError):
        reconstruct_batch(
            code16, helper, template.reshape(1, -1), template, codeword
        )
