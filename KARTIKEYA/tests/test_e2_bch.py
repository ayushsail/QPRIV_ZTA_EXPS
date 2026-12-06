"""BCH construction and decoder tests for E2."""

from __future__ import annotations

import numpy as np
import pytest

from src.fuzzy.bch_encoder import BCHCode, BCHConfig, DEFAULT_BCH_CONFIGS, build_codes


@pytest.fixture(scope="module")
def codes() -> dict[str, BCHCode]:
    return build_codes(DEFAULT_BCH_CONFIGS)


@pytest.mark.parametrize("config", DEFAULT_BCH_CONFIGS, ids=lambda c: c.name)
def test_parameters_match_galois(codes: dict[str, BCHCode], config: BCHConfig) -> None:
    code = codes[config.name]
    assert code.n == 31
    assert code.k == config.k
    assert code.t == (code.d - 1) // 2
    assert code.H.shape == (31 - config.k, 31)
    assert code.G.shape == (config.k, 31)
    assert code.generator_poly


def test_encode_and_decode_zero_errors(codes: dict[str, BCHCode]) -> None:
    rng = np.random.default_rng(11)
    code = codes["BCH_31_11_t5"]
    messages = rng.integers(0, 2, size=(64, code.k), dtype=np.uint8)
    codewords = code.encode(messages)
    assert codewords.shape == (64, 31)
    decoded, errors = code.decode_batch(codewords)
    assert np.array_equal(decoded, codewords)
    assert np.all(errors == 0)


@pytest.mark.parametrize("config", DEFAULT_BCH_CONFIGS, ids=lambda c: c.name)
def test_parity_check_vanishes_on_codewords(
    codes: dict[str, BCHCode], config: BCHConfig
) -> None:
    rng = np.random.default_rng(3)
    code = codes[config.name]
    messages = rng.integers(0, 2, size=(20, code.k), dtype=np.uint8)
    for codeword in code.encode(messages):
        assert code.is_codeword(codeword)


@pytest.mark.parametrize(
    "name", ["BCH_31_26_t1", "BCH_31_21_t2", "BCH_31_16_t3", "BCH_31_11_t5",
             "BCH_31_6_t7"]
)
def test_correction_within_t(codes: dict[str, BCHCode], name: str) -> None:
    rng = np.random.default_rng(5)
    code = codes[name]
    messages = rng.integers(0, 2, size=(100, code.k), dtype=np.uint8)
    codewords = code.encode(messages)
    received = codewords.copy()
    for row in range(received.shape[0]):
        positions = rng.choice(31, size=code.t, replace=False)
        received[row, positions] ^= 1
    decoded, errors = code.decode_batch(received)
    assert np.array_equal(decoded, codewords)
    assert np.all(errors == code.t)


def test_beyond_t_does_not_claim_the_original(codes: dict[str, BCHCode]) -> None:
    rng = np.random.default_rng(9)
    code = codes["BCH_31_26_t1"]
    messages = rng.integers(0, 2, size=(50, code.k), dtype=np.uint8)
    codewords = code.encode(messages)
    received = codewords.copy()
    for row in range(received.shape[0]):
        positions = rng.choice(31, size=2, replace=False)
        received[row, positions] ^= 1
    decoded, errors = code.decode_batch(received)
    # Not all beyond-t words recover the original, and any reported correction
    # stays within the guaranteed radius.
    assert not np.all(np.all(decoded == codewords, axis=1))
    assert np.all(errors <= code.t)


def test_decoder_matches_galois_on_arbitrary_words(codes: dict[str, BCHCode]) -> None:
    rng = np.random.default_rng(17)
    for name in ("BCH_31_26_t1", "BCH_31_11_t5"):
        code = codes[name]
        words = rng.integers(0, 2, size=(500, 31), dtype=np.uint8)
        ours, ours_errors = code.decode_batch(words)
        theirs, theirs_errors = code.code.decode(
            words, output="codeword", errors=True
        )
        assert np.array_equal(ours, np.asarray(theirs, dtype=np.uint8))
        assert np.array_equal(ours_errors, np.asarray(theirs_errors, dtype=np.int16))


def test_single_vector_api(codes: dict[str, BCHCode]) -> None:
    code = codes["BCH_31_16_t3"]
    message = np.array([1, 0, 1, 1, 0, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 1],
                       dtype=np.uint8)
    codeword = code.encode(message)
    decoded, errors = code.decode_one(codeword)
    assert np.array_equal(decoded, codeword)
    assert errors == 0
