"""One-class behavioral detectors for E1.

Score direction (documented once, used everywhere):

* ``distance(X)`` returns a non-negative anomaly distance.
  **Larger = more dissimilar from the enrolled user.**
* ``similarity(X)`` returns ``-distance``.
  **Larger = more genuine** (this is the score passed to ROC-AUC).
* An attempt is accepted when ``distance <= threshold``.  The threshold is
  selected on validation data only and then frozen.

Primary model
-------------
Mahalanobis distance from the enrolment mean with a regularised empirical
covariance.  The 31 CMU features contain 10 exact linear dependencies
(``DD = H + UD``), so the empirical covariance is rank 21 and singular.  A
fixed relative ridge ``lambda = ridge_relative * trace(Sigma) / d`` is added for
numerical stability.  This is a design/numerical choice fixed before looking at
test results, not a test-tuned hyperparameter.

Secondary baselines
-------------------
Euclidean and Manhattan distances from the enrolment centroid after per-feature
standardisation fitted on enrolment attempts only.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from .preprocessing import Standardizer, _as_2d_float


@dataclass
class MahalanobisDetector:
    """Regularised one-class Mahalanobis distance detector."""

    ridge_relative: float = 1.0e-3
    ddof: int = 1
    mean_: np.ndarray | None = field(default=None, init=False, repr=False)
    covariance_: np.ndarray | None = field(default=None, init=False, repr=False)
    covariance_regularised_: np.ndarray | None = field(
        default=None, init=False, repr=False
    )
    precision_: np.ndarray | None = field(default=None, init=False, repr=False)
    _chol: np.ndarray | None = field(default=None, init=False, repr=False)
    threshold_: float | None = field(default=None, init=False)
    name: str = field(default="mahalanobis", init=False)

    def __post_init__(self) -> None:
        if self.ridge_relative < 0:
            raise ValueError("ridge_relative must be non-negative")
        if self.ddof < 0:
            raise ValueError("ddof must be non-negative")

    def fit(self, X_enrolment: np.ndarray) -> "MahalanobisDetector":
        X = _as_2d_float(X_enrolment, "X_enrolment")
        n_samples, n_features = X.shape
        if n_samples < 2:
            raise ValueError("MahalanobisDetector needs at least two enrolment samples")

        self.mean_ = X.mean(axis=0)
        if n_features == 1:
            covariance = np.array([[np.var(X[:, 0], ddof=self.ddof)]])
        else:
            covariance = np.cov(X, rowvar=False, ddof=self.ddof)
        covariance = np.atleast_2d(np.asarray(covariance, dtype=float))
        self.covariance_ = covariance

        mean_variance = float(np.trace(covariance) / n_features)
        if not np.isfinite(mean_variance) or mean_variance <= 0:
            mean_variance = 1.0
        ridge = self.ridge_relative * mean_variance
        regularised = covariance + ridge * np.eye(n_features)
        regularised = 0.5 * (regularised + regularised.T)
        self.covariance_regularised_ = regularised

        # Cholesky with a tiny adaptive jitter only if the regularised matrix is
        # not numerically positive definite.
        jitter = 0.0
        for _ in range(8):
            try:
                chol = np.linalg.cholesky(regularised + jitter * np.eye(n_features))
                break
            except np.linalg.LinAlgError:
                jitter = max(1e-12, (jitter or ridge) * 10.0)
        else:  # pragma: no cover - defensive
            raise np.linalg.LinAlgError(
                "Could not factor the regularised covariance matrix"
            )
        self._chol = chol
        self.precision_ = np.linalg.inv(regularised + jitter * np.eye(n_features))
        return self

    def distance(self, X: np.ndarray) -> np.ndarray:
        if self.mean_ is None or self._chol is None:
            raise RuntimeError("MahalanobisDetector must be fitted before scoring")
        X = _as_2d_float(X)
        if X.shape[1] != self.mean_.shape[0]:
            raise ValueError(
                f"Expected {self.mean_.shape[0]} features, got {X.shape[1]}"
            )
        diff = X - self.mean_
        # Solve L z = diff^T, then ||z||_2 is the Mahalanobis distance.
        z = np.linalg.solve(self._chol, diff.T)
        return np.sqrt(np.einsum("ij,ij->j", z, z))

    def similarity(self, X: np.ndarray) -> np.ndarray:
        return -self.distance(X)

    def set_threshold(self, threshold: float) -> "MahalanobisDetector":
        self.threshold_ = float(threshold)
        return self

    def accept(self, X: np.ndarray) -> np.ndarray:
        return self.distance(X) <= self._require_threshold()

    def _require_threshold(self) -> float:
        if self.threshold_ is None:
            raise RuntimeError("Threshold has not been frozen with set_threshold()")
        return self.threshold_


@dataclass
class DistanceDetector:
    """Euclidean or Manhattan distance from the standardised enrolment centroid."""

    metric: str = "euclidean"
    ddof: int = 1
    std_floor: float = 1e-12
    centroid_: np.ndarray | None = field(default=None, init=False, repr=False)
    scaler_: Standardizer | None = field(default=None, init=False, repr=False)
    threshold_: float | None = field(default=None, init=False)
    name: str = field(init=False)

    def __post_init__(self) -> None:
        if self.metric not in ("euclidean", "manhattan"):
            raise ValueError("metric must be 'euclidean' or 'manhattan'")
        self.name = self.metric

    def fit(self, X_enrolment: np.ndarray) -> "DistanceDetector":
        X = _as_2d_float(X_enrolment, "X_enrolment")
        self.scaler_ = Standardizer(ddof=self.ddof, std_floor=self.std_floor).fit(X)
        Z = self.scaler_.transform(X)
        self.centroid_ = Z.mean(axis=0)
        return self

    def distance(self, X: np.ndarray) -> np.ndarray:
        if self.scaler_ is None or self.centroid_ is None:
            raise RuntimeError("DistanceDetector must be fitted before scoring")
        Z = self.scaler_.transform(X)
        diff = Z - self.centroid_
        if self.metric == "euclidean":
            return np.sqrt(np.einsum("ij,ij->i", diff, diff))
        return np.abs(diff).sum(axis=1)

    def similarity(self, X: np.ndarray) -> np.ndarray:
        return -self.distance(X)

    def set_threshold(self, threshold: float) -> "DistanceDetector":
        self.threshold_ = float(threshold)
        return self

    def accept(self, X: np.ndarray) -> np.ndarray:
        return self.distance(X) <= self._require_threshold()

    def _require_threshold(self) -> float:
        if self.threshold_ is None:
            raise RuntimeError("Threshold has not been frozen with set_threshold()")
        return self.threshold_
