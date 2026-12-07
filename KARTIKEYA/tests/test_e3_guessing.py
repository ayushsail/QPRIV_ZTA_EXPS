"""Unit tests for E3 budgeted guessing models and rank calculations."""

from __future__ import annotations

import itertools

import numpy as np
import pytest

from src.entropy.dependence import chow_liu_tree
from src.entropy.guessing_model import (
    ChowLiuModel,
    MarginalModel,
    RandomModel,
    TemplateModel,
    candidate_mass,
    candidate_rank_map,
    cross_entropy_summary,
    guessing_summary,
    ranks_for_words,
    success_flags,
)
from src.entropy.joint_entropy import (
    guessing_min_entropy_upper_bound,
    words_to_integers,
)


def test_marginal_model_top_candidate() -> None:
    model = MarginalModel(p1=np.array([0.9, 0.8, 0.2]))
    candidates, scores = model.top_candidates(8)
    assert candidates.shape == (8, 3)
    assert np.array_equal(candidates[0], np.array([1, 1, 0], dtype=np.uint8))
    expected = np.log2(0.9) + np.log2(0.8) + np.log2(0.8)
    assert np.isclose(scores[0], expected)
    assert np.all(np.diff(scores) <= 1e-12)
    assert len({tuple(row) for row in candidates.tolist()}) == 8


def test_marginal_best_first_matches_bruteforce() -> None:
    p1 = np.array([0.7, 0.3, 0.55, 0.9])
    model = MarginalModel(p1=p1)
    candidates, scores = model.top_candidates(16)
    all_words = np.array(list(itertools.product([0, 1], repeat=4)), dtype=np.uint8)
    probabilities = np.where(all_words.astype(bool), p1[None, :], 1.0 - p1[None, :])
    brute_scores = np.log2(probabilities).sum(axis=1)
    order = np.argsort(-brute_scores)
    assert np.allclose(scores, brute_scores[order])
    assert {tuple(row) for row in candidates.tolist()} == {
        tuple(row) for row in all_words[order].tolist()
    }


def test_chow_liu_model_candidates_match_product_model() -> None:
    rng = np.random.default_rng(0)
    n = 2000
    a = rng.integers(0, 2, size=(n, 1)).astype(np.uint8)
    b = a.copy()
    c = rng.integers(0, 2, size=(n, 1)).astype(np.uint8)
    bits = np.hstack([a, b, c])
    model = ChowLiuModel.fit(bits, smoothing=1.0)
    candidates, scores = model.top_candidates(8)
    components = model.log_prob_components(candidates)
    recomputed = components.sum(axis=1)
    assert np.allclose(scores, recomputed)
    assert np.all(np.diff(scores) <= 1e-12)
    assert len({tuple(row) for row in candidates.tolist()}) == 8
    tree = chow_liu_tree(bits)
    assert len(tree.edges) == 2


def test_chow_liu_reproducible() -> None:
    rng = np.random.default_rng(1)
    bits = rng.integers(0, 2, size=(500, 5)).astype(np.uint8)
    model = ChowLiuModel.fit(bits)
    first, first_scores = model.top_candidates(32)
    second, second_scores = model.top_candidates(32)
    assert np.array_equal(first, second)
    assert np.allclose(first_scores, second_scores)


def test_template_model_ranks_template_first() -> None:
    template = np.array([[1, 0, 1, 0]], dtype=np.uint8)
    model = TemplateModel.fit(template, flip_probability=0.1)
    candidates, scores = model.top_candidates(4)
    assert np.array_equal(candidates[0], template.reshape(-1))
    assert scores[0] > scores[1]
    assert len({tuple(row) for row in candidates.tolist()}) == 4


def test_random_model_reproducible_and_unique() -> None:
    first = RandomModel(n_bits=10, seed=7).top_candidates(100)[0]
    second = RandomModel(n_bits=10, seed=7).top_candidates(100)[0]
    assert np.array_equal(first, second)
    assert len({tuple(row) for row in first.tolist()}) == 100


def test_rank_map_and_success_flags() -> None:
    candidates = np.array(
        [[0, 0], [0, 1], [1, 0], [1, 1]], dtype=np.uint8
    )
    rank_map = candidate_rank_map(candidates)
    assert rank_map[int(words_to_integers(np.array([[1, 0]]))[0])] == 3
    ranks = ranks_for_words(
        np.array([[1, 0], [0, 0], [1, 1], [0, 0]], dtype=np.uint8), rank_map
    )
    assert ranks.tolist() == [3.0, 1.0, 4.0, 1.0]
    flags = success_flags(ranks, [1, 2, 4])
    assert flags[1].tolist() == [False, True, False, True]
    assert flags[4].tolist() == [True, True, True, True]
    assert np.isnan(ranks_for_words(np.array([[1, 1]]), {0: 1})[0])


def test_guessing_summary_counts_and_bounds() -> None:
    ranks = np.array([1.0, 2.0, 50.0, np.nan, np.nan])
    summary = guessing_summary(ranks, [10, 100])
    assert summary["n_attempts"] == 5
    assert summary["n_found"] == 3
    assert summary["success_at_10"] == 2
    assert summary["success_at_100"] == 3
    assert np.isclose(summary["found_rate"], 0.6)
    assert np.isclose(summary["top1_rate"], 0.2)
    with pytest.raises(ValueError):
        guessing_summary(np.array([]), [10])


def test_cross_entropy_of_uniform_model() -> None:
    model = MarginalModel(p1=np.full(2, 0.5))
    target = np.array([[0, 0], [0, 1], [1, 0], [1, 1]], dtype=np.uint8)
    summary = cross_entropy_summary(model, target)
    assert np.isclose(summary["mean_per_bit_cross_entropy_bits"], 1.0)
    assert np.isclose(summary["joint_word_cross_entropy_bits"], 2.0)


def test_candidate_mass() -> None:
    model = MarginalModel(p1=np.full(2, 0.5))
    _candidates, scores = model.top_candidates(4)
    assert np.isclose(candidate_mass(scores, 1), 0.25)
    assert np.isclose(candidate_mass(scores, 4), 1.0)


def test_guessing_upper_bound_from_success() -> None:
    assert np.isclose(guessing_min_entropy_upper_bound(100, 0.1), np.log2(1000))
    assert guessing_min_entropy_upper_bound(100, 0.0) is None
