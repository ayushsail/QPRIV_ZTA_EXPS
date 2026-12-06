"""Thresholding and evaluation metrics for E1.

Label convention: ``1`` = genuine, ``0`` = impostor.
Distance convention: smaller = more genuine.  Acceptance is ``distance <= t``.

EER definition used here
------------------------
For a set of genuine and impostor distances, error rates are evaluated at every
observed threshold (plus the two open endpoints).  The empirical FAR and FRR
curves are scanned for the first sign change of ``FAR - FRR``; the threshold and
the two error rates are then linearly interpolated between the two adjacent
operating points.  Exact score ties are handled by accepting ``distance <= t``.
This is documented so that the reported EER is reproducible.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import numpy as np
from sklearn.metrics import roc_auc_score, roc_curve


@dataclass(frozen=True)
class ThresholdEvaluation:
    threshold: float
    tp: int
    fp: int
    tn: int
    fn: int
    n_genuine: int
    n_impostor: int
    far: float
    frr: float
    tpr: float
    tnr: float
    accuracy: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class EERResult:
    threshold: float
    eer: float
    far: float
    frr: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _check_labels(distances: np.ndarray, labels: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    d = np.asarray(distances, dtype=float).reshape(-1)
    y = np.asarray(labels).astype(int).reshape(-1)
    if d.shape != y.shape:
        raise ValueError(f"distances and labels differ in length: {d.shape} vs {y.shape}")
    if d.size == 0:
        raise ValueError("No trials supplied")
    if not np.isfinite(d).all():
        raise ValueError("Distances contain NaN or infinite values")
    if not set(np.unique(y)).issubset({0, 1}):
        raise ValueError("labels must be 0 (impostor) or 1 (genuine)")
    if not (y == 1).any():
        raise ValueError("No genuine trials supplied")
    if not (y == 0).any():
        raise ValueError("No impostor trials supplied")
    return d, y


def error_rates_at_thresholds(
    distances: np.ndarray,
    labels: np.ndarray,
    thresholds: np.ndarray,
) -> tuple[np.ndarray, np.ndarray]:
    """Vectorised FAR/FRR at each distance threshold (accept ``d <= t``)."""
    d, y = _check_labels(distances, labels)
    t = np.asarray(thresholds, dtype=float).reshape(-1)
    genuine = np.sort(d[y == 1])
    impostor = np.sort(d[y == 0])

    tp = np.searchsorted(genuine, t, side="right")
    fp = np.searchsorted(impostor, t, side="right")
    far = fp / impostor.size
    frr = 1.0 - tp / genuine.size
    return far, frr


def evaluate_threshold(
    distances: np.ndarray, labels: np.ndarray, threshold: float
) -> ThresholdEvaluation:
    """Confusion matrix and rates at a frozen distance threshold."""
    d, y = _check_labels(distances, labels)
    accepted = d <= float(threshold)
    genuine = y == 1
    impostor = ~genuine

    tp = int(np.sum(accepted & genuine))
    fn = int(np.sum(~accepted & genuine))
    fp = int(np.sum(accepted & impostor))
    tn = int(np.sum(~accepted & impostor))
    n_genuine = int(genuine.sum())
    n_impostor = int(impostor.sum())

    far = fp / n_impostor if n_impostor else float("nan")
    frr = fn / n_genuine if n_genuine else float("nan")
    tpr = tp / n_genuine if n_genuine else float("nan")
    tnr = tn / n_impostor if n_impostor else float("nan")
    accuracy = (tp + tn) / (n_genuine + n_impostor)

    return ThresholdEvaluation(
        threshold=float(threshold),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        n_genuine=n_genuine,
        n_impostor=n_impostor,
        far=float(far),
        frr=float(frr),
        tpr=float(tpr),
        tnr=float(tnr),
        accuracy=float(accuracy),
    )


def select_threshold_at_eer(
    distances: np.ndarray, labels: np.ndarray
) -> EERResult:
    """Select the distance threshold where FAR and FRR cross (validation only).

    The returned threshold must be frozen before any test scoring.
    """
    d, y = _check_labels(distances, labels)
    unique = np.unique(d)
    candidates = np.concatenate(([-np.inf], unique, [np.inf]))
    far, frr = error_rates_at_thresholds(d, y, candidates)
    diff = far - frr

    idx = int(np.argmax(diff >= 0))
    if idx == 0:
        # Degenerate: even the most permissive endpoint has FAR <= FRR.
        return EERResult(
            threshold=float(unique[0]),
            eer=float(0.5 * (far[0] + frr[0])),
            far=float(far[0]),
            frr=float(frr[0]),
        )

    x0, x1 = candidates[idx - 1], candidates[idx]

    # Artificial open endpoint: report the adjacent observed score, since a
    # threshold of +/-infinity is not usable in a frozen deployment.
    if not np.isfinite(x0) or not np.isfinite(x1):
        j = idx if np.isfinite(x1) else idx - 1
        return EERResult(
            threshold=float(candidates[j]),
            eer=float(0.5 * (far[j] + frr[j])),
            far=float(far[j]),
            frr=float(frr[j]),
        )

    d0, d1 = float(diff[idx - 1]), float(diff[idx])
    frac = (0.0 - d0) / (d1 - d0)
    threshold = float(x0 + frac * (x1 - x0))
    far_e = float(far[idx - 1] + frac * (far[idx] - far[idx - 1]))
    frr_e = float(frr[idx - 1] + frac * (frr[idx] - frr[idx - 1]))
    return EERResult(
        threshold=threshold,
        eer=float(0.5 * (far_e + frr_e)),
        far=far_e,
        frr=frr_e,
    )


def compute_eer(distances: np.ndarray, labels: np.ndarray) -> float:
    """Equal error rate from distances (descriptive ROC summary)."""
    return select_threshold_at_eer(distances, labels).eer


def compute_auc(distances: np.ndarray, labels: np.ndarray) -> float:
    """ROC-AUC treating genuine as positive and similarity = -distance."""
    d, y = _check_labels(distances, labels)
    return float(roc_auc_score(y, -d))


def roc_points(
    distances: np.ndarray, labels: np.ndarray
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return FPR, TPR and distance thresholds (sklearn convention)."""
    d, y = _check_labels(distances, labels)
    fpr, tpr, score_thresholds = roc_curve(
        y, -d, drop_intermediate=False
    )
    # Convert the similarity threshold back to a distance threshold.
    distance_thresholds = -score_thresholds
    return fpr, tpr, distance_thresholds


def bootstrap_ci(
    values: np.ndarray | list[float],
    n_resamples: int = 2000,
    confidence: float = 0.95,
    seed: int = 20241202,
) -> dict[str, float]:
    """User-level percentile bootstrap CI for the mean.

    Resampling is by user/subject, never by individual typing attempt.
    """
    array = np.asarray(values, dtype=float).reshape(-1)
    array = array[np.isfinite(array)]
    if array.size == 0:
        raise ValueError("No finite values to bootstrap")
    if not 0 < confidence < 1:
        raise ValueError("confidence must lie strictly between 0 and 1")
    if n_resamples < 1:
        raise ValueError("n_resamples must be positive")

    rng = np.random.default_rng(seed)
    n = array.size
    indices = rng.integers(0, n, size=(n_resamples, n))
    means = array[indices].mean(axis=1)
    alpha = (1.0 - confidence) / 2.0
    low, high = np.percentile(means, [100 * alpha, 100 * (1 - alpha)])
    return {
        "mean": float(array.mean()),
        "ci_low": float(low),
        "ci_high": float(high),
        "n_users": int(n),
        "n_resamples": int(n_resamples),
        "confidence": float(confidence),
    }
