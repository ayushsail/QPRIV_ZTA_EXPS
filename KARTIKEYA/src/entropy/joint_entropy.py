"""Joint-word entropy estimators for 31-bit behavioral words.

The 31-bit word space has 2**31 possible values.  Even 200 test attempts per
user cannot cover it, so a plug-in estimate of joint entropy is dominated by
sample size: if every attempt is distinct the plug-in Shannon entropy is
exactly ``log2(n)`` and says nothing about the true 31-bit entropy.  The
functions below therefore report several quantities side by side and never
present a plug-in joint min-entropy as a proven lower bound:

* plug-in Shannon entropy and plug-in min-entropy of the observed words;
* Miller-Madow and Chao-Shen bias-corrected Shannon estimates;
* the number of distinct words, coverage and singleton counts;
* the sum of marginal Shannon entropies, which *is* a valid upper bound on
  the joint Shannon entropy (and therefore on joint min-entropy);
* the sum of marginal min-entropies, which is reported only as a descriptive
  per-bit total and is **not** a joint min-entropy;
* a bootstrap interval conditional on the observed support, clearly labelled
  as not covering unseen words.

No function in this module asserts that the behavioral source has 31 bits of
entropy.  A 31-bit representation is not a 31-bit secret.
"""

from __future__ import annotations

from typing import Any

import numpy as np

from .marginal_entropy import (
    min_entropy_from_p1,
    shannon_entropy_from_p1,
    validate_bit_matrix,
)


def words_to_integers(bits: np.ndarray | list) -> np.ndarray:
    """Encode each row of a bit matrix as an unsigned integer.

    Bit ``j`` contributes ``2**j``.  This is an internal representation used
    for counting and ranking; integer words are never written to result files
    as a substitute for the private bit-string.
    """
    array = validate_bit_matrix(bits)
    n_bits = int(array.shape[1])
    if n_bits > 63:
        raise ValueError("This encoder supports at most 63 bits per word")
    weights = np.left_shift(np.uint64(1), np.arange(n_bits, dtype=np.uint64))
    return array.astype(np.uint64) @ weights


def words_from_integers(words: np.ndarray | list[int], n_bits: int) -> np.ndarray:
    """Decode integer words into a 2-D uint8 bit matrix."""
    values = np.asarray(words, dtype=np.uint64).reshape(-1)
    if n_bits <= 0 or n_bits > 63:
        raise ValueError("n_bits must be in 1..63")
    shifts = np.arange(n_bits, dtype=np.uint64)
    return ((values[:, None] >> shifts[None, :]) & np.uint64(1)).astype(np.uint8)


def word_counts(bits: np.ndarray | list) -> tuple[np.ndarray, np.ndarray]:
    """Return distinct integer words and their counts, sorted by word value."""
    words = words_to_integers(bits)
    unique, counts = np.unique(words, return_counts=True)
    return unique.astype(np.uint64), counts.astype(np.int64)


def plugin_shannon_entropy(counts: np.ndarray | list[int]) -> float:
    """Plug-in Shannon entropy in bits from category counts."""
    counts = np.asarray(counts, dtype=float).reshape(-1)
    if counts.size == 0:
        raise ValueError("counts must not be empty")
    if np.any(counts < 0) or not np.isfinite(counts).all():
        raise ValueError("counts must be finite and non-negative")
    total = counts.sum()
    if total <= 0:
        raise ValueError("counts must sum to a positive value")
    probabilities = counts[counts > 0] / total
    return float(-np.sum(probabilities * np.log2(probabilities)))


def plugin_min_entropy(counts: np.ndarray | list[int]) -> float:
    """Plug-in min-entropy in bits from category counts.

    This is ``-log2(max_count / n)``.  It is an estimate of the min-entropy of
    the observed empirical distribution, not a lower bound on the true source.
    """
    counts = np.asarray(counts, dtype=float).reshape(-1)
    if counts.size == 0:
        raise ValueError("counts must not be empty")
    total = counts.sum()
    if total <= 0:
        raise ValueError("counts must sum to a positive value")
    return float(-np.log2(np.max(counts) / total))


def miller_madow_entropy(counts: np.ndarray | list[int]) -> float:
    """Miller-Madow bias-corrected Shannon entropy in bits.

    ``H_MM = H_plugin + (K_obs - 1) / (2 N ln 2)``.  The result is capped at
    ``log2(N)``, the maximum entropy achievable with N observations, to avoid
    reporting an impossible value for very sparse samples.
    """
    counts = np.asarray(counts, dtype=float).reshape(-1)
    n = float(counts.sum())
    if n <= 0:
        raise ValueError("counts must sum to a positive value")
    k_obs = float(np.count_nonzero(counts))
    corrected = plugin_shannon_entropy(counts) + (k_obs - 1.0) / (
        2.0 * n * np.log(2.0)
    )
    return float(min(max(corrected, 0.0), np.log2(n)))


def chao_shen_entropy(counts: np.ndarray | list[int]) -> float:
    """Chao-Shen coverage-adjusted Shannon entropy estimate in bits.

    The estimator down-weights the observed categories according to the
    estimated sample coverage ``C = 1 - f1/n``, where ``f1`` is the number of
    singleton categories.  If every observed category is a singleton the
    coverage estimate is zero and the function falls back to the plug-in
    estimate, because the coverage-adjusted formula is not defined there.
    The result is capped at ``log2(N)`` for the same reason as Miller-Madow.
    """
    counts = np.asarray(counts, dtype=float).reshape(-1)
    n = float(counts.sum())
    if n <= 0:
        raise ValueError("counts must sum to a positive value")
    f1 = float(np.count_nonzero(counts == 1))
    coverage = 1.0 - f1 / n
    if coverage <= 0.0 or not np.isfinite(coverage):
        return plugin_shannon_entropy(counts)
    probabilities = counts[counts > 0] / n
    adjusted = coverage * probabilities
    denominator = 1.0 - np.power(1.0 - adjusted, n)
    valid = (adjusted > 0.0) & (denominator > 0.0)
    if not valid.any():
        return plugin_shannon_entropy(counts)
    terms = -adjusted[valid] * np.log2(adjusted[valid]) / denominator[valid]
    estimate = float(terms.sum())
    return float(min(max(estimate, 0.0), np.log2(n)))


def marginal_shannon_sum_upper_bound(bits: np.ndarray | list) -> float:
    """Sum of marginal Shannon entropies: a valid joint Shannon upper bound.

    For any joint distribution, ``H(X_1,...,X_m) <= sum_j H(X_j)``.  Since
    min-entropy is never larger than Shannon entropy, this is also a valid
    upper bound on joint min-entropy.  It is an upper bound, not an estimate
    of the joint value.
    """
    array = validate_bit_matrix(bits)
    p1 = array.mean(axis=0, dtype=float)
    return float(np.sum(shannon_entropy_from_p1(p1)))


def marginal_min_entropy_sum(bits: np.ndarray | list) -> float:
    """Descriptive sum of per-bit marginal min-entropies.

    This value must not be reported as joint min-entropy: dependencies
    between bits make the true joint value smaller, and min-entropy is not
    additive in general.
    """
    array = validate_bit_matrix(bits)
    p1 = array.mean(axis=0, dtype=float)
    return float(np.sum(min_entropy_from_p1(p1)))


def bootstrap_joint_entropy(
    bits: np.ndarray | list,
    n_resamples: int = 2000,
    confidence: float = 0.95,
    seed: int = 20241202,
) -> dict[str, float]:
    """Percentile bootstrap for plug-in joint entropy over attempts.

    Rows are resampled with replacement.  The interval is conditional on the
    words that were observed: it does not represent uncertainty about words
    that never appeared in the sample.  This limitation is intentional and is
    reported with every use.
    """
    array = validate_bit_matrix(bits)
    if n_resamples < 1:
        raise ValueError("n_resamples must be positive")
    if not 0.0 < float(confidence) < 1.0:
        raise ValueError("confidence must lie strictly between 0 and 1")
    n = array.shape[0]
    rng = np.random.default_rng(seed)
    shannon_values = np.empty(n_resamples, dtype=float)
    min_values = np.empty(n_resamples, dtype=float)
    for i in range(n_resamples):
        sample = array[rng.integers(0, n, size=n)]
        _words, counts = word_counts(sample)
        shannon_values[i] = plugin_shannon_entropy(counts)
        min_values[i] = plugin_min_entropy(counts)
    alpha = (1.0 - float(confidence)) / 2.0
    shannon_low, shannon_high = np.percentile(
        shannon_values, [100.0 * alpha, 100.0 * (1.0 - alpha)]
    )
    min_low, min_high = np.percentile(
        min_values, [100.0 * alpha, 100.0 * (1.0 - alpha)]
    )
    return {
        "plugin_shannon_ci_low": float(shannon_low),
        "plugin_shannon_ci_high": float(shannon_high),
        "plugin_min_entropy_ci_low": float(min_low),
        "plugin_min_entropy_ci_high": float(min_high),
        "bootstrap_resamples": int(n_resamples),
        "confidence": float(confidence),
    }


def joint_entropy_summary(
    bits: np.ndarray | list,
    *,
    bootstrap_resamples: int = 2000,
    confidence: float = 0.95,
    seed: int = 20241202,
) -> dict[str, Any]:
    """Compute all E3 joint-word quantities for one set of attempts."""
    array = validate_bit_matrix(bits)
    n = int(array.shape[0])
    n_bits = int(array.shape[1])
    _words, counts = word_counts(array)
    n_distinct = int(counts.size)
    max_count = int(counts.max())
    singleton_count = int(np.count_nonzero(counts == 1))
    doubleton_count = int(np.count_nonzero(counts == 2))
    summary: dict[str, Any] = {
        "n_attempts": n,
        "n_bits": n_bits,
        "n_distinct_words": n_distinct,
        "max_word_count": max_count,
        "singleton_count": singleton_count,
        "doubleton_count": doubleton_count,
        "coverage": float(1.0 - singleton_count / n),
        "log2_distinct_words": float(np.log2(n_distinct)),
        "plugin_shannon_bits": plugin_shannon_entropy(counts),
        "miller_madow_bits": miller_madow_entropy(counts),
        "chao_shen_bits": chao_shen_entropy(counts),
        "plugin_min_entropy_bits": plugin_min_entropy(counts),
        "marginal_shannon_sum_upper_bound_bits": (
            marginal_shannon_sum_upper_bound(array)
        ),
        "marginal_min_entropy_sum_bits": marginal_min_entropy_sum(array),
        "log2_alphabet_bits": float(n_bits),
        "bootstrap_resamples": int(bootstrap_resamples),
        "confidence": float(confidence),
        "bootstrap_scope": (
            "conditional on observed support; excludes unseen 31-bit words"
        ),
    }
    if bootstrap_resamples > 0:
        summary.update(
            bootstrap_joint_entropy(
                array,
                n_resamples=bootstrap_resamples,
                confidence=confidence,
                seed=seed,
            )
        )
    else:
        summary.update(
            {
                "plugin_shannon_ci_low": float("nan"),
                "plugin_shannon_ci_high": float("nan"),
                "plugin_min_entropy_ci_low": float("nan"),
                "plugin_min_entropy_ci_high": float("nan"),
            }
        )
    return summary


def guessing_min_entropy_upper_bound(
    budget: int,
    success_probability: float,
) -> float | None:
    """Valid min-entropy upper bound implied by a guessing attack.

    If an attacker guesses the exact value with probability ``p`` using at
    most ``B`` candidates, then ``p <= B * 2**(-H_inf)`` for any distribution,
    hence ``H_inf <= log2(B / p)``.  With no successful guess (``p = 0``) the
    inequality gives no finite bound and ``None`` is returned.  The bound is an
    upper bound, not an entropy estimate.
    """
    if int(budget) < 1:
        raise ValueError("budget must be at least 1")
    p = float(success_probability)
    if not np.isfinite(p) or p < 0.0 or p > 1.0:
        raise ValueError("success_probability must be in [0, 1]")
    if p == 0.0:
        return None
    return float(max(0.0, np.log2(float(budget) / p)))
