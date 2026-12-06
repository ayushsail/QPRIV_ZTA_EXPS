"""Dependence, correlation and repeated-observation diagnostics for E3.

Correlation is a linear dependence measure and is not a complete measurement
of statistical dependence.  The module therefore also implements pairwise
mutual information and a Chow-Liu maximum-mutual-information tree, which is
used by the practical guessing model.  Mutual-information values are plug-in
estimates and are positively biased in small samples; the tree is used as a
predictive model, not as a formal independence test.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

import numpy as np
from scipy.stats import spearmanr

from .marginal_entropy import (
    shannon_entropy_from_p1,
    validate_bit_matrix,
)


@dataclass(frozen=True)
class TreeStructure:
    """A Chow-Liu tree over bit positions.

    ``parent[v]`` is the parent bit index of bit ``v`` (or -1 for the root).
    ``order`` lists bit indices in an order where every parent precedes its
    children, which makes both scoring and candidate generation straightforward.
    """

    parent: np.ndarray
    order: np.ndarray
    edges: tuple[tuple[int, int, float], ...]
    mutual_information: np.ndarray
    root: int


def _as_float_bits(bits: np.ndarray | list) -> np.ndarray:
    return validate_bit_matrix(bits).astype(float)


def pearson_correlation(bits: np.ndarray | list) -> np.ndarray:
    """Pearson correlation matrix for bit columns.

    A bit with zero variance has undefined correlation with every other bit;
    the corresponding row and column are returned as ``nan`` rather than 0 so
    that callers cannot silently treat a constant bit as independent.  The
    diagonal is 1 for non-constant bits and ``nan`` for constant bits.
    """
    array = _as_float_bits(bits)
    n, m = array.shape
    if n < 2:
        raise ValueError("At least two observations are required for correlation")
    means = array.mean(axis=0)
    centred = array - means
    std = np.sqrt((centred * centred).sum(axis=0) / (n - 1))
    constant = std <= 1e-12
    covariance = (centred.T @ centred) / (n - 1)
    denominator = np.outer(std, std)
    with np.errstate(divide="ignore", invalid="ignore"):
        correlation = covariance / denominator
    correlation[constant, :] = np.nan
    correlation[:, constant] = np.nan
    correlation = np.clip(correlation, -1.0, 1.0)
    np.fill_diagonal(correlation, np.where(constant, np.nan, 1.0))
    return correlation


def pairwise_mutual_information(bits: np.ndarray | list) -> np.ndarray:
    """Plug-in pairwise mutual information matrix in bits.

    ``MI(X;X)`` is set to the marginal Shannon entropy.  The estimate is
    positively biased when samples are small; the bias is documented and is
    not treated as evidence of dependence on its own.
    """
    array = validate_bit_matrix(bits)
    n, m = array.shape
    if n == 0:
        raise ValueError("At least one observation is required")
    values = array.astype(float)
    ones = values.sum(axis=0)
    c11 = values.T @ values
    c10 = ones[:, None] - c11
    c01 = ones[None, :] - c11
    c00 = n - c11 - c10 - c01

    p_i1 = ones / n
    p_j1 = ones / n
    mutual = np.zeros((m, m), dtype=float)
    for a in (0, 1):
        for b in (0, 1):
            counts = c11 if (a == 1 and b == 1) else (
                c10 if (a == 1 and b == 0) else (
                    c01 if (a == 0 and b == 1) else c00
                )
            )
            p_ab = counts / n
            p_a = p_i1 if a == 1 else 1.0 - p_i1
            p_b = p_j1 if b == 1 else 1.0 - p_j1
            denominator = p_a[:, None] * p_b[None, :]
            valid = (p_ab > 0.0) & (denominator > 0.0)
            term = np.zeros_like(p_ab)
            term[valid] = p_ab[valid] * np.log2(p_ab[valid] / denominator[valid])
            mutual += term
    mutual = np.maximum(mutual, 0.0)
    mutual = (mutual + mutual.T) / 2.0
    np.fill_diagonal(mutual, shannon_entropy_from_p1(p_i1))
    return mutual


def chow_liu_tree(bits: np.ndarray | list) -> TreeStructure:
    """Build a deterministic Chow-Liu tree from plug-in mutual information.

    The maximum spanning tree is found with Prim's algorithm starting at bit
    0.  Ties are broken by the lowest bit index, so the structure is
    reproducible.  When all mutual information is zero the tree is still a
    valid spanning tree, but it carries no dependence information.
    """
    mutual = pairwise_mutual_information(bits)
    m = mutual.shape[0]
    in_tree = np.zeros(m, dtype=bool)
    in_tree[0] = True
    best = np.full(m, -np.inf, dtype=float)
    parent = np.full(m, -1, dtype=int)
    best[1:] = mutual[0, 1:]
    parent[1:] = 0

    edges: list[tuple[int, int, float]] = []
    for _ in range(m - 1):
        candidates = np.where(in_tree, -np.inf, best)
        k = int(np.argmax(candidates))
        if not np.isfinite(candidates[k]):
            # Degenerate/zero-information case: attach the next node to the
            # lowest-index node already in the tree.
            k = int(np.flatnonzero(~in_tree)[0])
            parent[k] = int(np.flatnonzero(in_tree)[0])
            weight = 0.0
        else:
            weight = float(mutual[parent[k], k])
        edges.append((int(parent[k]), int(k), weight))
        in_tree[k] = True
        for j in range(m):
            if not in_tree[j] and mutual[k, j] > best[j]:
                best[j] = mutual[k, j]
                parent[j] = k

    adjacency: list[list[int]] = [[] for _ in range(m)]
    for a, b, _weight in edges:
        adjacency[a].append(b)
        adjacency[b].append(a)
    order: list[int] = [0]
    parent_by_bit = np.full(m, -1, dtype=int)
    seen = {0}
    for node in order:
        for neighbour in adjacency[node]:
            if neighbour not in seen:
                seen.add(neighbour)
                parent_by_bit[neighbour] = node
                order.append(neighbour)
    if len(order) != m:
        raise RuntimeError("Chow-Liu tree construction produced a disconnected graph")
    return TreeStructure(
        parent=parent_by_bit,
        order=np.asarray(order, dtype=int),
        edges=tuple(edges),
        mutual_information=mutual,
        root=0,
    )


def fisher_mean_correlation(matrices: Iterable[np.ndarray]) -> tuple[np.ndarray, np.ndarray]:
    """Average correlation matrices across users with Fisher z transform.

    ``nan`` entries (constant bits for a user) are ignored.  Returns the mean
    correlation matrix and the number of users contributing to each cell.
    """
    stack = np.asarray(list(matrices), dtype=float)
    if stack.ndim != 3:
        raise ValueError("Expected a sequence of square correlation matrices")
    clipped = np.clip(stack, -1.0 + 1e-12, 1.0 - 1e-12)
    z_values = np.arctanh(clipped)
    valid = np.isfinite(z_values)
    counts = valid.sum(axis=0)
    with np.errstate(invalid="ignore", divide="ignore"):
        mean_z = np.where(counts > 0, np.nansum(z_values, axis=0) / counts, np.nan)
    mean_correlation = np.tanh(mean_z)
    np.fill_diagonal(mean_correlation, 1.0)
    return mean_correlation, counts


def feature_correlation_matrix(
    features: np.ndarray | list,
    method: str = "spearman",
) -> np.ndarray:
    """Feature-to-feature correlation matrix.

    Spearman is the default because timing features are skewed and contain
    exact linear identities (DD = H + UD) that Pearson also captures but whose
    interpretation is less robust to outlying timings.
    """
    array = np.asarray(features, dtype=float)
    if array.ndim != 2:
        raise ValueError("features must be a 2-D array")
    if array.shape[0] < 2 or array.shape[1] < 2:
        raise ValueError("At least two observations and two features are required")
    if not np.isfinite(array).all():
        raise ValueError("features contain NaN or infinite values")
    if method == "spearman":
        matrix = np.asarray(spearmanr(array, axis=0).statistic, dtype=float)
    elif method == "pearson":
        matrix = np.corrcoef(array, rowvar=False)
    else:
        raise ValueError("method must be 'spearman' or 'pearson'")
    return matrix


def numerical_rank(matrix: np.ndarray, tol: float = 1e-8) -> int:
    """Numerical rank using singular values relative to the largest one."""
    array = np.asarray(matrix, dtype=float)
    if array.ndim != 2:
        raise ValueError("matrix must be 2-D")
    singular = np.linalg.svd(array, compute_uv=False)
    if singular.size == 0 or singular[0] <= 0.0:
        return 0
    return int(np.count_nonzero(singular > float(tol) * singular[0]))


def condition_number(matrix: np.ndarray) -> float:
    """Condition number from the singular-value ratio (inf if singular)."""
    singular = np.linalg.svd(np.asarray(matrix, dtype=float), compute_uv=False)
    if singular.size == 0:
        raise ValueError("matrix must not be empty")
    if singular[-1] <= 0.0:
        return float("inf")
    return float(singular[0] / singular[-1])


def correlation_summary(
    matrix: np.ndarray,
    *,
    threshold: float = 0.95,
    top_k: int = 10,
) -> dict[str, Any]:
    """Summarise off-diagonal correlation values and list the strongest pairs."""
    array = np.asarray(matrix, dtype=float)
    if array.ndim != 2 or array.shape[0] != array.shape[1]:
        raise ValueError("matrix must be square")
    m = array.shape[0]
    rows, columns = np.triu_indices(m, k=1)
    values = array[rows, columns]
    finite = np.isfinite(values)
    values = values[finite]
    rows = rows[finite]
    columns = columns[finite]
    if values.size == 0:
        return {
            "n_pairs": 0,
            "mean_abs": float("nan"),
            "max_abs": float("nan"),
            "n_abs_ge_threshold": 0,
            "top_pairs": [],
        }
    order = np.argsort(-np.abs(values))[: max(0, int(top_k))]
    top_pairs = [
        {
            "bit_i": int(rows[i]),
            "bit_j": int(columns[i]),
            "correlation": float(values[i]),
            "abs_correlation": float(abs(values[i])),
        }
        for i in order
    ]
    return {
        "n_pairs": int(values.size),
        "mean_abs": float(np.mean(np.abs(values))),
        "max_abs": float(np.max(np.abs(values))),
        "n_abs_ge_threshold": int(np.sum(np.abs(values) >= float(threshold))),
        "top_pairs": top_pairs,
    }


def bit_agreement(bits: np.ndarray | list, reference: np.ndarray | list) -> np.ndarray:
    """Per-bit fraction of rows equal to a single reference word."""
    array = validate_bit_matrix(bits)
    reference_bits = validate_bit_matrix(reference)
    if reference_bits.shape[0] != 1:
        raise ValueError("reference must contain exactly one word")
    if array.shape[1] != reference_bits.shape[1]:
        raise ValueError("bit width mismatch")
    return (array == reference_bits).mean(axis=0)


def consecutive_repeat_metrics(bits: np.ndarray | list) -> dict[str, float]:
    """Predictability of an attempt from the immediately preceding attempt.

    The input must already be in chronological order.  Returns the fraction of
    consecutive pairs that are identical, the per-bit accuracy of copying the
    previous attempt, and the mean Hamming distance between consecutive words.
    """
    array = validate_bit_matrix(bits)
    if array.shape[0] < 2:
        raise ValueError("At least two attempts are required")
    previous = array[:-1]
    current = array[1:]
    return {
        "consecutive_exact_match_rate": float(np.mean(np.all(previous == current, axis=1))),
        "previous_attempt_bit_accuracy": float(np.mean(previous == current)),
        "consecutive_hamming_mean": float(np.mean(np.count_nonzero(previous != current, axis=1))),
    }


def session_stability(
    bits_by_session: Mapping[Any, np.ndarray],
    template: np.ndarray,
) -> list[dict[str, Any]]:
    """Per-session agreement with the enrolled template.

    Each session's rows are compared with the single enrolled template.  The
    function also records the session's majority word and its Hamming distance
    to the template, which is a stricter repeated-session comparison.
    """
    rows: list[dict[str, Any]] = []
    template_bits = validate_bit_matrix(template)
    if template_bits.shape[0] != 1:
        raise ValueError("template must contain exactly one word")
    for session, bits in bits_by_session.items():
        array = validate_bit_matrix(bits)
        if array.shape[1] != template_bits.shape[1]:
            raise ValueError("bit width mismatch")
        agreement = bit_agreement(array, template_bits)
        majority = (array.mean(axis=0) >= 0.5).astype(np.uint8).reshape(1, -1)
        rows.append(
            {
                "session_id": session,
                "n_attempts": int(array.shape[0]),
                "mean_template_agreement": float(agreement.mean()),
                "min_bit_agreement": float(agreement.min()),
                "bits_agreement_lt_0_8": int((agreement < 0.8).sum()),
                "mean_hamming_to_template": float(
                    np.mean(np.count_nonzero(array != template_bits, axis=1))
                ),
                "session_majority_hamming_to_template": int(
                    np.count_nonzero(majority != template_bits)
                ),
                "session_majority": majority.reshape(-1),
            }
        )
    return rows
