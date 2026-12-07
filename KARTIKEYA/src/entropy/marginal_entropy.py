"""Marginal entropy estimators for binary behavioral bits.

The primary quantity required by E3 is the per-bit marginal min-entropy

    H_inf(X_j) = -log2(max(P(X_j=0), P(X_j=1)))

estimated from empirical counts.  Shannon entropy is also reported because it
is needed for a valid upper bound on the joint entropy (the joint Shannon
entropy of a vector is never larger than the sum of its marginal Shannon
entropies).  Min-entropy is *not* additive in the same way, so the marginal
min-entropies are never summed and called a joint min-entropy.

All estimates are empirical.  They are not formal lower bounds on the entropy
of the underlying source, and a finite sample can only estimate the
distribution it observed.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from scipy.stats import norm


def validate_bit_matrix(bits: np.ndarray | list, name: str = "bits") -> np.ndarray:
    """Return a validated 2-D uint8 matrix of 0/1 bits.

    A one-dimensional input is treated as a single bit column so that callers
    can compute the entropy of one bit without reshaping by hand.  Empty input
    is rejected instead of returning a misleading entropy value.
    """
    array = np.asarray(bits)
    if array.ndim == 1:
        array = array.reshape(-1, 1)
    if array.ndim != 2:
        raise ValueError(f"{name} must be a 1-D or 2-D array, got shape {array.shape}")
    if array.shape[0] == 0 or array.shape[1] == 0:
        raise ValueError(f"{name} must contain at least one observation and one bit")
    if not np.isin(array, (0, 1)).all():
        raise ValueError(f"{name} must contain only 0 and 1")
    return array.astype(np.uint8, copy=False)


def empirical_probabilities(bits: np.ndarray | list) -> tuple[np.ndarray, np.ndarray]:
    """Return empirical P(bit=0) and P(bit=1) for every column."""
    array = validate_bit_matrix(bits)
    p1 = array.mean(axis=0, dtype=float)
    p0 = 1.0 - p1
    return p0, p1


def min_entropy_from_p1(p1: np.ndarray | list[float]) -> np.ndarray:
    """Marginal min-entropy in bits from P(bit=1).

    ``max(p, 1-p)`` is 1 for a deterministic bit and 1/2 for a uniform bit,
    giving 0 bits and 1 bit respectively.  A tiny negative value caused by
    floating-point round-off is normalised to zero.
    """
    p = np.asarray(p1, dtype=float)
    if np.any(~np.isfinite(p)) or np.any((p < 0.0) | (p > 1.0)):
        raise ValueError("p1 must contain finite probabilities in [0, 1]")
    max_probability = np.maximum(p, 1.0 - p)
    entropy = -np.log2(max_probability)
    entropy[np.isclose(entropy, 0.0, atol=1e-15)] = 0.0
    return entropy


def shannon_entropy_from_p1(p1: np.ndarray | list[float]) -> np.ndarray:
    """Binary Shannon entropy in bits from P(bit=1)."""
    p = np.asarray(p1, dtype=float)
    if np.any(~np.isfinite(p)) or np.any((p < 0.0) | (p > 1.0)):
        raise ValueError("p1 must contain finite probabilities in [0, 1]")
    q = 1.0 - p
    entropy = np.zeros_like(p)
    interior = (p > 0.0) & (p < 1.0)
    entropy[interior] = -(
        p[interior] * np.log2(p[interior])
        + q[interior] * np.log2(q[interior])
    )
    entropy[np.isclose(entropy, 0.0, atol=1e-15)] = 0.0
    return entropy


def wilson_interval(
    successes: np.ndarray | list[int],
    n: np.ndarray | list[int] | int,
    confidence: float = 0.95,
) -> tuple[np.ndarray, np.ndarray]:
    """Wilson score interval for a binomial proportion.

    The Wilson interval is used instead of the normal approximation because
    many per-bit probabilities are close to 0 or 1, where the normal interval
    can leave the [0, 1] range or collapse to zero width.
    """
    if not 0.0 < float(confidence) < 1.0:
        raise ValueError("confidence must lie strictly between 0 and 1")
    k = np.asarray(successes, dtype=float)
    n_array = np.asarray(n, dtype=float)
    if n_array.ndim == 0:
        n_array = np.full_like(k, float(n_array))
    if k.shape != n_array.shape:
        raise ValueError("successes and n must have the same shape")
    if np.any(n_array <= 0):
        raise ValueError("n must be positive")
    if np.any((k < 0) | (k > n_array)):
        raise ValueError("successes must lie in [0, n]")
    p = k / n_array
    z = float(norm.ppf(1.0 - (1.0 - float(confidence)) / 2.0))
    denominator = 1.0 + z * z / n_array
    centre = (p + z * z / (2.0 * n_array)) / denominator
    half = (
        z
        * np.sqrt(p * (1.0 - p) / n_array + z * z / (4.0 * n_array * n_array))
        / denominator
    )
    low = np.clip(centre - half, 0.0, 1.0)
    high = np.clip(centre + half, 0.0, 1.0)
    return low, high


def min_entropy_interval(
    p_low: np.ndarray | list[float],
    p_high: np.ndarray | list[float],
) -> tuple[np.ndarray, np.ndarray]:
    """Conservative min-entropy interval implied by a P(bit=1) interval.

    ``max(p, 1-p)`` is V-shaped.  Over ``[p_low, p_high]`` its maximum is at an
    endpoint and its minimum is 1/2 when the interval contains 0.5, otherwise
    at an endpoint.  The returned entropy interval therefore brackets every
    min-entropy value consistent with the probability interval.
    """
    low = np.asarray(p_low, dtype=float)
    high = np.asarray(p_high, dtype=float)
    if low.shape != high.shape:
        raise ValueError("p_low and p_high must have the same shape")
    if np.any((low < 0.0) | (high > 1.0) | (low > high)):
        raise ValueError("probability interval must satisfy 0 <= low <= high <= 1")
    max_over_interval = np.maximum(
        np.maximum(low, 1.0 - low), np.maximum(high, 1.0 - high)
    )
    min_at_endpoints = np.minimum(
        np.maximum(low, 1.0 - low), np.maximum(high, 1.0 - high)
    )
    contains_half = (low <= 0.5) & (high >= 0.5)
    min_over_interval = np.where(contains_half, 0.5, min_at_endpoints)
    entropy_low = -np.log2(max_over_interval)
    entropy_high = -np.log2(min_over_interval)
    entropy_low[np.isclose(entropy_low, 0.0, atol=1e-15)] = 0.0
    return entropy_low, entropy_high


def marginal_entropy_summary(
    bits: np.ndarray | list,
    confidence: float = 0.95,
) -> dict[str, np.ndarray | int]:
    """Per-bit counts, probabilities, entropies and Wilson intervals.

    Returns arrays whose length is the number of bit columns.  ``n`` is the
    number of observations (rows), not the number of bits.
    """
    array = validate_bit_matrix(bits)
    n = int(array.shape[0])
    counts_1 = array.sum(axis=0, dtype=int)
    counts_0 = n - counts_1
    p0, p1 = empirical_probabilities(array)
    p1_low, p1_high = wilson_interval(counts_1, n, confidence=confidence)
    h_low, h_high = min_entropy_interval(p1_low, p1_high)
    return {
        "n_observations": n,
        "count_0": counts_0,
        "count_1": counts_1,
        "p0": p0,
        "p1": p1,
        "max_probability": np.maximum(p0, p1),
        "min_entropy_bits": min_entropy_from_p1(p1),
        "shannon_entropy_bits": shannon_entropy_from_p1(p1),
        "p1_ci_low": p1_low,
        "p1_ci_high": p1_high,
        "min_entropy_ci_low": h_low,
        "min_entropy_ci_high": h_high,
    }


def summarise_entropy_values(values: np.ndarray | list[float]) -> dict[str, float]:
    """Descriptive mean/median/SD/min/max for a set of entropy values."""
    array = np.asarray(values, dtype=float).reshape(-1)
    array = array[np.isfinite(array)]
    if array.size == 0:
        raise ValueError("No finite entropy values to summarise")
    return {
        "mean": float(array.mean()),
        "median": float(np.median(array)),
        "std": float(np.std(array, ddof=1)) if array.size > 1 else float("nan"),
        "min": float(array.min()),
        "max": float(array.max()),
        "n": int(array.size),
    }
