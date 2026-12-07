"""Unit tests for E3 marginal and joint entropy estimators."""

from __future__ import annotations

import numpy as np
import pytest

from src.entropy.joint_entropy import (
    bootstrap_joint_entropy,
    chao_shen_entropy,
    guessing_min_entropy_upper_bound,
    joint_entropy_summary,
    marginal_min_entropy_sum,
    marginal_shannon_sum_upper_bound,
    miller_madow_entropy,
    plugin_min_entropy,
    plugin_shannon_entropy,
    word_counts,
    words_from_integers,
    words_to_integers,
)
from src.entropy.marginal_entropy import (
    marginal_entropy_summary,
    min_entropy_from_p1,
    min_entropy_interval,
    shannon_entropy_from_p1,
    summarise_entropy_values,
    validate_bit_matrix,
    wilson_interval,
)


def test_min_entropy_known_values() -> None:
    p1 = np.array([0.0, 1.0, 0.5, 0.75, 0.9])
    expected = np.array([0.0, 0.0, 1.0, -np.log2(0.75), -np.log2(0.9)])
    assert np.allclose(min_entropy_from_p1(p1), expected)


def test_min_entropy_all_zero_and_all_one() -> None:
    zeros = np.zeros((10, 3), dtype=np.uint8)
    ones = np.ones((10, 3), dtype=np.uint8)
    assert np.array_equal(min_entropy_from_p1(zeros.mean(axis=0)), np.zeros(3))
    assert np.array_equal(min_entropy_from_p1(ones.mean(axis=0)), np.zeros(3))


def test_shannon_uniform_and_deterministic() -> None:
    assert shannon_entropy_from_p1(np.array([0.0, 1.0])).tolist() == [0.0, 0.0]
    assert np.allclose(shannon_entropy_from_p1(np.array([0.5])), [1.0])


def test_marginal_summary_counts_and_intervals() -> None:
    bits = np.array([[0, 1], [0, 1], [1, 1], [0, 1]], dtype=np.uint8)
    summary = marginal_entropy_summary(bits)
    assert summary["n_observations"] == 4
    assert summary["count_1"].tolist() == [1, 4]
    assert summary["count_0"].tolist() == [3, 0]
    assert np.allclose(summary["p1"], [0.25, 1.0])
    assert np.allclose(summary["min_entropy_bits"], [-np.log2(0.75), 0.0])
    low, high = summary["min_entropy_ci_low"], summary["min_entropy_ci_high"]
    assert np.all(low <= summary["min_entropy_bits"] + 1e-12)
    assert np.all(high >= summary["min_entropy_bits"] - 1e-12)


def test_wilson_interval_edges() -> None:
    low, high = wilson_interval(np.array([0, 10]), 10)
    assert np.isclose(low[0], 0.0)
    assert np.isclose(high[1], 1.0)
    assert high[0] > 0.0
    assert 0.7 < low[1] < 1.0


def test_min_entropy_interval_contains_half() -> None:
    low, high = min_entropy_interval(np.array([0.4]), np.array([0.6]))
    assert np.isclose(low[0], -np.log2(0.6))
    assert np.isclose(high[0], 1.0)
    low2, high2 = min_entropy_interval(np.array([0.9]), np.array([0.95]))
    assert low2[0] <= high2[0]
    assert np.isclose(low2[0], -np.log2(0.95))


def test_uniform_bits_estimate_close_to_one() -> None:
    rng = np.random.default_rng(0)
    bits = rng.integers(0, 2, size=(5000, 4), dtype=np.uint8)
    summary = marginal_entropy_summary(bits)
    assert np.all(summary["min_entropy_bits"] > 0.97)
    assert np.all(summary["shannon_entropy_bits"] > 0.99)


def test_validate_bit_matrix_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        validate_bit_matrix(np.empty((0, 3), dtype=np.uint8))
    with pytest.raises(ValueError):
        validate_bit_matrix(np.array([[0, 2]], dtype=np.uint8))
    with pytest.raises(ValueError):
        validate_bit_matrix(np.zeros((2, 2, 2), dtype=np.uint8))


def test_repeated_identical_word_has_zero_joint_entropy() -> None:
    word = np.array([1, 0, 1, 1], dtype=np.uint8)
    bits = np.tile(word, (20, 1))
    summary = joint_entropy_summary(bits, bootstrap_resamples=0)
    assert summary["n_distinct_words"] == 1
    assert summary["max_word_count"] == 20
    assert summary["plugin_shannon_bits"] == 0.0
    assert summary["plugin_min_entropy_bits"] == 0.0


def test_independent_bits_joint_matches_sum() -> None:
    rng = np.random.default_rng(1)
    bits = rng.integers(0, 2, size=(4000, 3), dtype=np.uint8)
    summary = joint_entropy_summary(bits, bootstrap_resamples=0)
    assert 2.9 < summary["plugin_shannon_bits"] <= 3.0
    assert summary["plugin_shannon_bits"] <= (
        summary["marginal_shannon_sum_upper_bound_bits"] + 1e-12
    )
    assert summary["n_distinct_words"] == 8


def test_perfectly_correlated_bits_joint_is_one_bit() -> None:
    rng = np.random.default_rng(2)
    base = rng.integers(0, 2, size=(4000, 1), dtype=np.uint8)
    bits = np.hstack([base, base, base])
    summary = joint_entropy_summary(bits, bootstrap_resamples=0)
    assert abs(summary["plugin_shannon_bits"] - 1.0) < 0.01
    assert summary["marginal_shannon_sum_upper_bound_bits"] > 2.9
    assert summary["plugin_shannon_bits"] < summary["marginal_shannon_sum_upper_bound_bits"]


def test_plugin_joint_entropy_is_sample_limited() -> None:
    bits = np.array(
        [[0, 0, 0], [0, 0, 1], [0, 1, 0], [0, 1, 1],
         [1, 0, 0], [1, 0, 1], [1, 1, 0], [1, 1, 1]],
        dtype=np.uint8,
    )
    summary = joint_entropy_summary(bits, bootstrap_resamples=0)
    assert np.isclose(summary["plugin_shannon_bits"], np.log2(8))
    assert np.isclose(summary["log2_distinct_words"], 3.0)
    assert summary["n_distinct_words"] == 8


def test_empty_joint_input_rejected() -> None:
    with pytest.raises(ValueError):
        joint_entropy_summary(np.empty((0, 3), dtype=np.uint8), bootstrap_resamples=0)


def test_miller_madow_and_chao_shen_are_bounded() -> None:
    counts = np.array([10, 1], dtype=int)
    mm = miller_madow_entropy(counts)
    cs = chao_shen_entropy(counts)
    assert 0.0 <= mm <= np.log2(11)
    assert 0.0 <= cs <= np.log2(11)
    assert plugin_min_entropy(counts) >= 0.0
    assert plugin_shannon_entropy(counts) >= 0.0


def test_marginal_sums_are_distinct_quantities() -> None:
    rng = np.random.default_rng(3)
    bits = rng.integers(0, 2, size=(500, 5), dtype=np.uint8)
    total_min = marginal_min_entropy_sum(bits)
    total_shannon = marginal_shannon_sum_upper_bound(bits)
    assert total_shannon >= total_min - 1e-12
    assert total_shannon <= 5.0 + 1e-12


def test_bootstrap_joint_entropy_seed_reproducible() -> None:
    rng = np.random.default_rng(4)
    bits = rng.integers(0, 2, size=(60, 5), dtype=np.uint8)
    first = bootstrap_joint_entropy(bits, n_resamples=50, seed=7)
    second = bootstrap_joint_entropy(bits, n_resamples=50, seed=7)
    assert first == second
    assert first["plugin_shannon_ci_low"] <= first["plugin_shannon_ci_high"]


def test_word_integer_roundtrip() -> None:
    rng = np.random.default_rng(5)
    bits = rng.integers(0, 2, size=(20, 7), dtype=np.uint8)
    integers = words_to_integers(bits)
    recovered = words_from_integers(integers, 7)
    assert np.array_equal(bits, recovered)
    unique, counts = word_counts(bits)
    assert len(unique) == len(counts)


def test_guessing_bound_semantics() -> None:
    assert np.isclose(guessing_min_entropy_upper_bound(1000, 0.5), np.log2(2000))
    assert guessing_min_entropy_upper_bound(1000, 0.0) is None
    assert np.isclose(guessing_min_entropy_upper_bound(1000, 1.0), np.log2(1000))
    with pytest.raises(ValueError):
        guessing_min_entropy_upper_bound(0, 0.5)
    with pytest.raises(ValueError):
        guessing_min_entropy_upper_bound(10, 1.5)


def test_summarise_entropy_values() -> None:
    summary = summarise_entropy_values([0.0, 1.0, 0.5])
    assert summary["n"] == 3
    assert np.isclose(summary["mean"], 0.5)
    assert np.isclose(summary["median"], 0.5)
