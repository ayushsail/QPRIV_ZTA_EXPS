"""Behavioral detector unit tests (score direction and known distances)."""

from __future__ import annotations

import numpy as np
import pytest

from src.behavioral_model import DistanceDetector, MahalanobisDetector

# Mean zero and population covariance = identity.
IDENTITY_DATA = np.array(
    [[1.0, 1.0], [-1.0, 1.0], [1.0, -1.0], [-1.0, -1.0]]
)


def test_mahalanobis_known_distance_with_identity_covariance():
    model = MahalanobisDetector(ridge_relative=0.0, ddof=0).fit(IDENTITY_DATA)
    distances = model.distance(np.array([[0.0, 0.0], [2.0, 0.0], [0.0, -3.0]]))
    assert distances.tolist() == pytest.approx([0.0, 2.0, 3.0], abs=1e-12)


def test_mahalanobis_regularisation_is_finite_on_redundant_features():
    rng = np.random.default_rng(3)
    base = rng.normal(size=(150, 5))
    X = np.column_stack([base, base[:, 0] + base[:, 1]])  # exact dependency
    model = MahalanobisDetector(ridge_relative=1e-3).fit(X)
    distances = model.distance(X[:10])
    assert np.isfinite(distances).all()
    assert (distances >= 0).all()


def test_euclidean_and_manhattan_known_distances():
    euclidean = DistanceDetector(metric="euclidean", ddof=0).fit(IDENTITY_DATA)
    manhattan = DistanceDetector(metric="manhattan", ddof=0).fit(IDENTITY_DATA)
    point = np.array([[3.0, 4.0]])
    assert euclidean.distance(point)[0] == pytest.approx(5.0)
    assert manhattan.distance(point)[0] == pytest.approx(7.0)


def test_similarity_is_negative_distance():
    model = MahalanobisDetector(ridge_relative=0.0, ddof=0).fit(IDENTITY_DATA)
    X = np.array([[1.0, 2.0], [3.0, 4.0]])
    assert np.allclose(model.similarity(X), -model.distance(X))


def test_accept_uses_less_than_or_equal_and_frozen_threshold():
    model = DistanceDetector(metric="euclidean", ddof=0).fit(IDENTITY_DATA)
    model.set_threshold(5.0)
    distances = model.distance(np.array([[3.0, 4.0], [3.0, 4.1]]))
    accepted = model.accept(np.array([[3.0, 4.0], [3.0, 4.1]]))
    assert bool(accepted[0])
    assert not bool(accepted[1])
    assert distances[0] == pytest.approx(5.0)


def test_threshold_must_be_set_before_accept():
    model = DistanceDetector(metric="euclidean").fit(IDENTITY_DATA)
    with pytest.raises(RuntimeError):
        model.accept(np.array([[0.0, 0.0]]))


def test_mahalanobis_fit_uses_enrolment_mean():
    rng = np.random.default_rng(4)
    X = rng.normal(size=(50, 3))
    model = MahalanobisDetector().fit(X)
    assert np.allclose(model.mean_, X.mean(axis=0))


def test_invalid_metric_rejected():
    with pytest.raises(ValueError):
        DistanceDetector(metric="cosine")
