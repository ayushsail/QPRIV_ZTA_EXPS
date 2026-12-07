"""Metric definitions: FAR, FRR, EER, ROC-AUC and user bootstrap."""

from __future__ import annotations

import numpy as np
import pytest

from src.metrics import (
    bootstrap_ci,
    compute_auc,
    compute_eer,
    error_rates_at_thresholds,
    evaluate_threshold,
    select_threshold_at_eer,
)


def _toy():
    distances = np.array([0.1, 0.2, 0.3, 0.7, 0.8])
    labels = np.array([1, 1, 1, 0, 0])
    return distances, labels


def test_far_frr_at_threshold():
    distances, labels = _toy()
    result = evaluate_threshold(distances, labels, 0.3)
    assert (result.tp, result.fp, result.tn, result.fn) == (3, 0, 2, 0)
    assert result.far == 0.0
    assert result.frr == 0.0
    assert result.n_genuine == 3
    assert result.n_impostor == 2


def test_far_frr_when_all_rejected():
    distances, labels = _toy()
    result = evaluate_threshold(distances, labels, 0.0)
    assert result.far == 0.0
    assert result.frr == 1.0


def test_far_frr_when_all_accepted():
    distances, labels = _toy()
    result = evaluate_threshold(distances, labels, 99.0)
    assert result.far == 1.0
    assert result.frr == 0.0


def test_equal_score_is_accepted():
    distances = np.array([1.0, 1.0])
    labels = np.array([1, 0])
    result = evaluate_threshold(distances, labels, 1.0)
    assert result.fp == 1 and result.tp == 1


def test_error_rates_vectorised():
    distances, labels = _toy()
    far, frr = error_rates_at_thresholds(distances, labels, np.array([0.0, 0.3, 99.0]))
    assert far.tolist() == [0.0, 0.0, 1.0]
    assert frr.tolist() == [1.0, 0.0, 0.0]


def test_perfect_separation_has_zero_eer_and_auc_one():
    genuine = np.array([0.0, 0.1, 0.2, 0.3])
    impostor = np.array([2.0, 2.1, 2.2, 2.3])
    distances = np.concatenate([genuine, impostor])
    labels = np.concatenate([np.ones(len(genuine)), np.zeros(len(impostor))])
    result = select_threshold_at_eer(distances, labels)
    assert result.eer == pytest.approx(0.0)
    assert 0.3 <= result.threshold <= 2.0
    assert compute_eer(distances, labels) == pytest.approx(0.0)
    assert compute_auc(distances, labels) == pytest.approx(1.0)


def test_reversed_scores_have_auc_zero():
    genuine = np.array([2.0, 2.1, 2.2, 2.3])
    impostor = np.array([0.0, 0.1, 0.2, 0.3])
    distances = np.concatenate([genuine, impostor])
    labels = np.concatenate([np.ones(len(genuine)), np.zeros(len(impostor))])
    assert compute_auc(distances, labels) == pytest.approx(0.0)
    assert compute_eer(distances, labels) == pytest.approx(1.0)


def test_auc_chance_level_for_identical_distributions():
    rng = np.random.default_rng(5)
    genuine = rng.normal(size=500)
    impostor = rng.normal(size=500)
    distances = np.concatenate([genuine, impostor])
    labels = np.concatenate([np.ones(500), np.zeros(500)])
    assert compute_auc(distances, labels) == pytest.approx(0.5, abs=0.06)


def test_eer_interpolation_between_operating_points():
    # At t=0.5: FAR=0, FRR=0.5. At t=1.0: FAR=0.5, FRR=0.5.
    genuine = np.array([0.5, 1.5])
    impostor = np.array([1.0, 2.0])
    distances = np.concatenate([genuine, impostor])
    labels = np.concatenate([np.ones(2), np.zeros(2)])
    result = select_threshold_at_eer(distances, labels)
    assert result.eer == pytest.approx(0.5)
    assert result.threshold == pytest.approx(1.0)


def test_bootstrap_ci_contains_sample_mean():
    values = np.arange(1.0, 52.0)
    result = bootstrap_ci(values, n_resamples=500, confidence=0.95, seed=1)
    assert result["mean"] == pytest.approx(26.0)
    assert result["ci_low"] <= result["mean"] <= result["ci_high"]
    assert result["ci_low"] < result["ci_high"]
    assert result["n_users"] == 51


def test_invalid_inputs_raise():
    with pytest.raises(ValueError):
        compute_auc(np.array([1.0, 2.0]), np.array([1, 1]))
    with pytest.raises(ValueError):
        evaluate_threshold(np.array([1.0]), np.array([0]), 1.0)
    with pytest.raises(ValueError):
        select_threshold_at_eer(np.array([np.nan, 1.0]), np.array([1, 0]))
    with pytest.raises(ValueError):
        bootstrap_ci([], n_resamples=10)
