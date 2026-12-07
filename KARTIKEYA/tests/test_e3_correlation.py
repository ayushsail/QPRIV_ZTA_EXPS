"""Unit tests for E3 correlation and dependence diagnostics."""

from __future__ import annotations

import numpy as np
import pytest

from src.entropy.dependence import (
    bit_agreement,
    chow_liu_tree,
    condition_number,
    consecutive_repeat_metrics,
    correlation_summary,
    feature_correlation_matrix,
    fisher_mean_correlation,
    numerical_rank,
    pairwise_mutual_information,
    pearson_correlation,
    session_stability,
)
from src.entropy.marginal_entropy import shannon_entropy_from_p1


def test_pearson_identical_and_independent() -> None:
    rng = np.random.default_rng(0)
    base = rng.integers(0, 2, size=(5000, 1)).astype(np.uint8)
    independent = rng.integers(0, 2, size=(5000, 1)).astype(np.uint8)
    bits = np.hstack([base, base, independent])
    matrix = pearson_correlation(bits)
    assert np.isclose(matrix[0, 1], 1.0)
    assert abs(matrix[0, 2]) < 0.08
    assert abs(matrix[1, 2]) < 0.08


def test_pearson_constant_bit_is_nan_not_zero() -> None:
    bits = np.array([[0, 1], [0, 0], [0, 1], [0, 0]], dtype=np.uint8)
    matrix = pearson_correlation(bits)
    assert np.isnan(matrix[0, 1])
    assert np.isnan(matrix[1, 0])
    assert np.isnan(matrix[0, 0])


def test_mutual_information_identical_and_independent() -> None:
    rng = np.random.default_rng(1)
    base = rng.integers(0, 2, size=(5000, 1)).astype(np.uint8)
    independent = rng.integers(0, 2, size=(5000, 1)).astype(np.uint8)
    bits = np.hstack([base, base, independent])
    mutual = pairwise_mutual_information(bits)
    expected = float(shannon_entropy_from_p1(bits.mean(axis=0))[0])
    assert np.isclose(mutual[0, 1], expected, atol=0.02)
    assert mutual[0, 2] < 0.02
    assert np.allclose(mutual, mutual.T)


def test_chow_liu_finds_duplicate_dependence() -> None:
    rng = np.random.default_rng(2)
    base = rng.integers(0, 2, size=(4000, 1)).astype(np.uint8)
    independent = rng.integers(0, 2, size=(4000, 1)).astype(np.uint8)
    bits = np.hstack([base, base, independent])
    tree = chow_liu_tree(bits)
    assert tree.parent.shape == (3,)
    assert len(tree.edges) == 2
    assert len(set(tree.order.tolist())) == 3
    weights = {(min(a, b), max(a, b)): weight for a, b, weight in tree.edges}
    assert (0, 1) in weights
    assert weights[(0, 1)] > 0.9


def test_chow_liu_is_deterministic() -> None:
    rng = np.random.default_rng(3)
    bits = rng.integers(0, 2, size=(300, 6)).astype(np.uint8)
    first = chow_liu_tree(bits)
    second = chow_liu_tree(bits)
    assert np.array_equal(first.parent, second.parent)
    assert np.array_equal(first.order, second.order)
    assert first.edges == second.edges


def test_correlation_summary_threshold() -> None:
    matrix = np.array(
        [[1.0, 0.96, 0.1], [0.96, 1.0, -0.2], [0.1, -0.2, 1.0]]
    )
    summary = correlation_summary(matrix, threshold=0.95)
    assert summary["n_pairs"] == 3
    assert summary["n_abs_ge_threshold"] == 1
    assert summary["max_abs"] > 0.95
    assert summary["top_pairs"][0]["bit_i"] == 0
    assert summary["top_pairs"][0]["bit_j"] == 1


def test_feature_correlation_rank_for_linear_identity() -> None:
    rng = np.random.default_rng(4)
    h = rng.normal(size=200)
    ud = rng.normal(size=200)
    dd = h + ud
    features = np.column_stack([h, dd, ud])
    matrix = feature_correlation_matrix(features, method="pearson")
    assert numerical_rank(matrix) == 2
    assert condition_number(matrix) > 1e6


def test_consecutive_repeat_metrics() -> None:
    repeated = np.tile(np.array([1, 0, 1], dtype=np.uint8), (10, 1))
    metrics = consecutive_repeat_metrics(repeated)
    assert metrics["consecutive_exact_match_rate"] == 1.0
    assert metrics["previous_attempt_bit_accuracy"] == 1.0
    assert metrics["consecutive_hamming_mean"] == 0.0

    alternating = np.array([[0, 0], [1, 1], [0, 0], [1, 1]], dtype=np.uint8)
    metrics = consecutive_repeat_metrics(alternating)
    assert metrics["consecutive_exact_match_rate"] == 0.0
    assert metrics["previous_attempt_bit_accuracy"] == 0.0
    assert metrics["consecutive_hamming_mean"] == 2.0


def test_fisher_mean_correlation_ignores_nan() -> None:
    first = np.array([[1.0, 0.4], [0.4, 1.0]])
    second = np.array([[1.0, np.nan], [np.nan, 1.0]])
    mean, counts = fisher_mean_correlation([first, second])
    assert np.isclose(mean[0, 1], np.tanh(np.arctanh(0.4)))
    assert counts[0, 1] == 1
    assert np.isclose(mean[0, 0], 1.0)


def test_bit_agreement_and_session_stability() -> None:
    template = np.array([[1, 1, 0]], dtype=np.uint8)
    session = np.array([[1, 1, 0], [1, 0, 0], [0, 1, 0]], dtype=np.uint8)
    agreement = bit_agreement(session, template)
    assert np.allclose(agreement, [2 / 3, 2 / 3, 1.0])
    rows = session_stability({5: session}, template)
    assert rows[0]["session_id"] == 5
    assert rows[0]["n_attempts"] == 3
    assert rows[0]["session_majority_hamming_to_template"] == 0


def test_numerical_rank_and_condition_of_singular_matrix() -> None:
    matrix = np.array([[1.0, 2.0], [2.0, 4.0]])
    assert numerical_rank(matrix) == 1
    assert condition_number(matrix) > 1e12
    with pytest.raises(ValueError):
        pearson_correlation(np.array([[0, 1, 1]], dtype=np.uint8))
