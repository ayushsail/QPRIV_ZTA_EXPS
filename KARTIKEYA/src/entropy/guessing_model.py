"""Practical attacker models and budgeted word-guessing for E3.

Three models are implemented:

* ``MarginalModel`` — independent Bernoulli bits, fitted on permitted data;
* ``ChowLiuModel`` — a Chow-Liu tree over pairwise mutual information, which
  captures some dependence between bits;
* ``TemplateModel`` — a sensitivity model that starts from an exposed enrolled
  template and proposes words by increasing Hamming distance.

Candidates are generated with a deterministic best-first search.  Because all
incremental log-probabilities are non-positive, popping complete words from
the priority queue yields the exact top-B words under the model (ties are
broken deterministically).  Budgets are experimental settings, not claimed
security levels.
"""

from __future__ import annotations

import heapq
import itertools
from dataclasses import dataclass
from typing import Any, Iterable

import numpy as np

from .dependence import TreeStructure, chow_liu_tree
from .joint_entropy import (
    guessing_min_entropy_upper_bound,
    words_from_integers,
    words_to_integers,
)
from .marginal_entropy import validate_bit_matrix

_EPS = 1e-12


def _fit_cpts(
    bits: np.ndarray,
    tree: TreeStructure,
    smoothing: float = 1.0,
) -> dict[int, Any]:
    """Fit root and parent-conditional Bernoulli probabilities with smoothing."""
    array = validate_bit_matrix(bits)
    n = array.shape[0]
    if smoothing < 0.0:
        raise ValueError("smoothing must be non-negative")
    cpts: dict[int, Any] = {}
    for bit in tree.order:
        parent = int(tree.parent[bit])
        if parent == -1:
            count_1 = float(array[:, bit].sum())
            cpts[bit] = np.array(
                [
                    (n - count_1 + smoothing) / (n + 2.0 * smoothing),
                    (count_1 + smoothing) / (n + 2.0 * smoothing),
                ],
                dtype=float,
            )
        else:
            table = np.full((2, 2), float(smoothing), dtype=float)
            np.add.at(table, (array[:, parent], array[:, bit]), 1.0)
            table /= table.sum(axis=1, keepdims=True)
            cpts[bit] = (parent, table)
    return cpts


def _remaining_upper_bounds(
    order: np.ndarray,
    parent: np.ndarray,
    cpts: dict[int, Any],
) -> np.ndarray:
    """Admissible optimistic bound on the score of unassigned bits.

    ``ub[pos]`` is the sum, over positions ``pos..m-1``, of the largest local
    log-probability that any parent/child value could contribute.  Every future
    term is non-positive, so adding this bound to a partial score never
    underestimates a descendant's true score.  The bound is what makes the
    best-first search tractable at a 10,000-word budget.
    """
    m = len(order)
    ub = np.zeros(m + 1, dtype=float)
    for position in range(m - 1, -1, -1):
        bit = int(order[position])
        bit_parent = int(parent[bit])
        if bit_parent == -1:
            probabilities = np.asarray(cpts[bit], dtype=float)
            maximum = float(probabilities.max())
        else:
            _parent_index, table = cpts[bit]
            maximum = float(np.asarray(table, dtype=float).max())
        ub[position] = ub[position + 1] + (
            float(np.log2(maximum)) if maximum > 0.0 else -np.inf
        )
    return ub


def _best_first_candidates(
    order: np.ndarray,
    parent: np.ndarray,
    cpts: dict[int, Any],
    n_bits: int,
    budget: int,
) -> tuple[np.ndarray, np.ndarray]:
    """Return up to ``budget`` highest-probability words under a tree model.

    A* over assignments in topological order with the admissible bound from
    :func:`_remaining_upper_bounds`.  Complete words are emitted in
    non-increasing true score, and the result is sorted once more so ties are
    stable.
    """
    if budget < 1:
        raise ValueError("budget must be at least 1")
    upper = _remaining_upper_bounds(order, parent, cpts)
    # Heap entries: (-(score + upper), counter, position, mask, score).
    heap: list[tuple[float, int, int, int, float]] = [
        (-(0.0 + float(upper[0])), 0, 0, 0, 0.0)
    ]
    counter = 0
    words: list[int] = []
    scores: list[float] = []
    while heap and len(words) < budget:
        _priority, _tie, position, mask, score = heapq.heappop(heap)
        if position == len(order):
            words.append(mask)
            scores.append(score)
            continue
        bit = int(order[position])
        bit_parent = int(parent[bit])
        if bit_parent == -1:
            probabilities = cpts[bit]
            p0, p1 = float(probabilities[0]), float(probabilities[1])
        else:
            _parent_index, table = cpts[bit]
            parent_bit = (mask >> bit_parent) & 1
            p0, p1 = float(table[parent_bit, 0]), float(table[parent_bit, 1])
        for child_bit, probability in ((0, p0), (1, p1)):
            if probability <= 0.0:
                continue
            new_mask = mask | (child_bit << bit)
            new_score = score + float(np.log2(probability))
            counter += 1
            priority = new_score + float(upper[position + 1])
            heapq.heappush(
                heap,
                (-priority, counter, position + 1, new_mask, new_score),
            )
    masks = np.asarray(words, dtype=np.uint64)
    scores_array = np.asarray(scores, dtype=float)
    if scores_array.size > 1:
        order_by_score = np.argsort(-scores_array, kind="stable")
        masks = masks[order_by_score]
        scores_array = scores_array[order_by_score]
    return words_from_integers(masks, n_bits), scores_array


def _independent_candidates(
    p1: np.ndarray,
    budget: int,
) -> tuple[np.ndarray, np.ndarray]:
    """Exact top-``budget`` words for independent Bernoulli bits.

    The most likely word is the per-bit argmax.  Flipping a bit has a positive
    log-odds cost, so the ranked words are the subsets of flips with the
    smallest total cost.  The standard ``O(k log k)`` subset enumeration is
    used instead of expanding a 31-level prefix tree, which is intractable at
    a 10,000-word budget.
    """
    if budget < 1:
        raise ValueError("budget must be at least 1")
    probabilities = np.asarray(p1, dtype=float).reshape(-1)
    if probabilities.size == 0:
        raise ValueError("p1 must not be empty")
    base = (probabilities >= 0.5).astype(np.uint8)
    base_log_probability = float(
        np.log2(np.maximum(probabilities, 1.0 - probabilities)).sum()
    )
    with np.errstate(divide="ignore", invalid="ignore"):
        costs = np.abs(np.log2(probabilities / (1.0 - probabilities)))
    costs = np.nan_to_num(costs, nan=0.0, posinf=np.inf)
    order = np.argsort(costs, kind="stable")
    sorted_costs = costs[order]
    n_bits = probabilities.size
    words: list[np.ndarray] = []
    scores: list[float] = []
    heap: list[tuple[float, int, int]] = [(0.0, -1, 0)]
    while heap and len(words) < budget:
        total_cost, last, mask = heapq.heappop(heap)
        word = base.copy()
        for position in range(n_bits):
            if (mask >> position) & 1:
                word[int(order[position])] ^= 1
        words.append(word)
        scores.append(base_log_probability - total_cost)
        nxt = last + 1
        if nxt < n_bits:
            heapq.heappush(
                heap,
                (total_cost + float(sorted_costs[nxt]), nxt, mask | (1 << nxt)),
            )
            if last >= 0:
                replaced = (
                    total_cost
                    - float(sorted_costs[last])
                    + float(sorted_costs[nxt])
                )
                heapq.heappush(
                    heap,
                    (
                        replaced,
                        nxt,
                        (mask ^ (1 << last)) | (1 << nxt),
                    ),
                )
    return np.vstack(words), np.asarray(scores, dtype=float)


@dataclass
class MarginalModel:
    """Independent Bernoulli model fitted on permitted bit words."""

    p1: np.ndarray
    smoothing: float = 1.0
    name: str = "marginal"

    @classmethod
    def fit(
        cls,
        bits: np.ndarray | list,
        *,
        smoothing: float = 1.0,
        group_ids: np.ndarray | list | None = None,
        shrinkage: float = 0.0,
        name: str = "marginal",
    ) -> "MarginalModel":
        array = validate_bit_matrix(bits)
        n = array.shape[0]
        if smoothing < 0.0:
            raise ValueError("smoothing must be non-negative")
        counts = array.sum(axis=0, dtype=float)
        p1 = (counts + smoothing) / (n + 2.0 * smoothing)
        if group_ids is not None:
            groups = np.asarray(group_ids).reshape(-1)
            if groups.size != p1.size:
                raise ValueError("group_ids must have one entry per bit")
            if not 0.0 <= float(shrinkage) <= 1.0:
                raise ValueError("shrinkage must be in [0, 1]")
            if shrinkage > 0.0:
                group_means = {
                    group: float(p1[groups == group].mean())
                    for group in np.unique(groups)
                }
                prior = np.asarray([group_means[group] for group in groups])
                p1 = (1.0 - float(shrinkage)) * p1 + float(shrinkage) * prior
        p1 = np.clip(p1, _EPS, 1.0 - _EPS)
        return cls(p1=p1, smoothing=float(smoothing), name=name)

    def log_prob_components(self, words: np.ndarray | list) -> np.ndarray:
        array = validate_bit_matrix(words)
        if array.shape[1] != self.p1.size:
            raise ValueError("bit width mismatch")
        return np.where(
            array.astype(bool),
            np.log2(self.p1)[None, :],
            np.log2(1.0 - self.p1)[None, :],
        )

    def top_candidates(self, budget: int) -> tuple[np.ndarray, np.ndarray]:
        return _independent_candidates(self.p1, budget)


@dataclass
class ChowLiuModel:
    """Chow-Liu tree model fitted on permitted bit words."""

    tree: TreeStructure
    cpts: dict[int, Any]
    smoothing: float = 1.0
    name: str = "chow_liu"

    @classmethod
    def fit(
        cls,
        bits: np.ndarray | list,
        *,
        smoothing: float = 1.0,
        name: str = "chow_liu",
    ) -> "ChowLiuModel":
        array = validate_bit_matrix(bits)
        tree = chow_liu_tree(array)
        cpts = _fit_cpts(array, tree, smoothing=smoothing)
        return cls(tree=tree, cpts=cpts, smoothing=float(smoothing), name=name)

    def log_prob_components(self, words: np.ndarray | list) -> np.ndarray:
        array = validate_bit_matrix(words)
        n_bits = int(array.shape[1])
        if n_bits != self.tree.parent.size:
            raise ValueError("bit width mismatch")
        components = np.empty((array.shape[0], n_bits), dtype=float)
        for bit in self.tree.order:
            bit = int(bit)
            parent = int(self.tree.parent[bit])
            if parent == -1:
                probabilities = self.cpts[bit]
                components[:, bit] = np.log2(probabilities[array[:, bit]])
            else:
                _parent_index, table = self.cpts[bit]
                components[:, bit] = np.log2(
                    table[array[:, parent], array[:, bit]]
                )
        return components

    def top_candidates(self, budget: int) -> tuple[np.ndarray, np.ndarray]:
        return _best_first_candidates(
            self.tree.order,
            self.tree.parent,
            self.cpts,
            int(self.tree.parent.size),
            budget,
        )


@dataclass
class TemplateModel:
    """Sensitivity model based on an exposed enrolled template.

    Candidates are ordered by increasing Hamming distance from the template.
    The confidence is the probability under an independent bit-flip channel
    with the provided flip probability, but the ranking itself is purely by
    distance.  This model is only used to quantify the effect of exposing the
    stored template; it is not part of the baseline auxiliary-data attack.
    """

    template: np.ndarray
    flip_probability: float
    name: str = "template"

    @classmethod
    def fit(
        cls,
        template: np.ndarray | list,
        *,
        flip_probability: float,
        name: str = "template",
    ) -> "TemplateModel":
        bits = validate_bit_matrix(template)
        if bits.shape[0] != 1:
            raise ValueError("template must contain exactly one word")
        if not 0.0 < float(flip_probability) < 1.0:
            raise ValueError("flip_probability must be in (0, 1)")
        return cls(
            template=bits.reshape(-1).copy(),
            flip_probability=float(flip_probability),
            name=name,
        )

    def log_prob_components(self, words: np.ndarray | list) -> np.ndarray:
        array = validate_bit_matrix(words)
        if array.shape[1] != self.template.size:
            raise ValueError("bit width mismatch")
        p1 = np.where(self.template.astype(bool), 1.0 - self.flip_probability,
                      self.flip_probability)
        return np.where(
            array.astype(bool),
            np.log2(p1)[None, :],
            np.log2(1.0 - p1)[None, :],
        )

    def top_candidates(self, budget: int) -> tuple[np.ndarray, np.ndarray]:
        if budget < 1:
            raise ValueError("budget must be at least 1")
        template = self.template.astype(np.uint8)
        n_bits = int(template.size)
        words: list[np.ndarray] = []
        scores: list[float] = []
        p = self.flip_probability
        for distance in range(n_bits + 1):
            for positions in itertools.combinations(range(n_bits), distance):
                word = template.copy()
                if positions:
                    word[list(positions)] ^= 1
                words.append(word)
                scores.append(
                    distance * float(np.log2(p))
                    + (n_bits - distance) * float(np.log2(1.0 - p))
                )
                if len(words) >= budget:
                    return np.vstack(words), np.asarray(scores, dtype=float)
        return np.vstack(words), np.asarray(scores, dtype=float)


@dataclass
class RandomModel:
    """Seeded uniform candidate list, used only as a chance baseline."""

    n_bits: int
    seed: int
    name: str = "random"

    def top_candidates(self, budget: int) -> tuple[np.ndarray, np.ndarray]:
        if budget < 1:
            raise ValueError("budget must be at least 1")
        rng = np.random.default_rng(int(self.seed))
        values: list[np.uint64] = []
        seen: set[int] = set()
        limit = 1 << int(self.n_bits)
        while len(values) < budget:
            draws = rng.integers(0, limit, size=max(budget * 2, 32), dtype=np.uint64)
            for draw in draws:
                key = int(draw)
                if key not in seen:
                    seen.add(key)
                    values.append(np.uint64(key))
                    if len(values) == budget:
                        break
        # Sorting makes the rank map deterministic and independent of draw order.
        values.sort()
        masks = np.asarray(values, dtype=np.uint64)
        words = words_from_integers(masks, int(self.n_bits))
        scores = np.full(words.shape[0], -float(self.n_bits), dtype=float)
        return words, scores

    def log_prob_components(self, words: np.ndarray | list) -> np.ndarray:
        array = validate_bit_matrix(words)
        if array.shape[1] != int(self.n_bits):
            raise ValueError("bit width mismatch")
        return np.full(array.shape, -1.0, dtype=float)


def candidate_rank_map(candidates: np.ndarray | list) -> dict[int, int]:
    """Map each candidate word to its 1-based rank (first occurrence wins)."""
    bits = validate_bit_matrix(candidates)
    integers = words_to_integers(bits)
    rank_map: dict[int, int] = {}
    for rank, value in enumerate(integers, start=1):
        key = int(value)
        if key not in rank_map:
            rank_map[key] = rank
    return rank_map


def ranks_for_words(
    words: np.ndarray | list,
    rank_map: dict[int, int],
) -> np.ndarray:
    """True-word ranks; ``nan`` means the word was not in the candidate list."""
    bits = validate_bit_matrix(words)
    integers = words_to_integers(bits)
    return np.asarray(
        [rank_map.get(int(value), np.nan) for value in integers],
        dtype=float,
    )


def success_flags(ranks: np.ndarray | list[float], budgets: Iterable[int]) -> dict[int, np.ndarray]:
    """Boolean success arrays for each candidate budget."""
    values = np.asarray(ranks, dtype=float).reshape(-1)
    flags: dict[int, np.ndarray] = {}
    for budget in budgets:
        budget = int(budget)
        if budget < 1:
            raise ValueError("budgets must be positive")
        flags[budget] = np.isfinite(values) & (values <= budget)
    return flags


def guessing_summary(
    ranks: np.ndarray | list[float],
    budgets: Iterable[int],
) -> dict[str, Any]:
    """Per-user or pooled guessing statistics from true-word ranks."""
    values = np.asarray(ranks, dtype=float).reshape(-1)
    if values.size == 0:
        raise ValueError("ranks must not be empty")
    budgets = [int(budget) for budget in budgets]
    flags = success_flags(values, budgets)
    found = np.isfinite(values)
    result: dict[str, Any] = {
        "n_attempts": int(values.size),
        "n_found": int(found.sum()),
        "found_rate": float(found.mean()),
        "mean_rank_found": float(values[found].mean()) if found.any() else float("nan"),
        "median_rank_found": float(np.median(values[found])) if found.any() else float("nan"),
        "min_rank_found": float(values[found].min()) if found.any() else float("nan"),
        "max_rank_found": float(values[found].max()) if found.any() else float("nan"),
        "top1_rate": float((values == 1).mean()),
    }
    for budget in budgets:
        result[f"success_at_{budget}"] = int(flags[budget].sum())
        result[f"success_rate_at_{budget}"] = float(flags[budget].mean())
    return result


def top_candidate_confidence(scores: np.ndarray | list[float]) -> float:
    """Probability of the highest-ranked candidate under the model."""
    values = np.asarray(scores, dtype=float).reshape(-1)
    if values.size == 0:
        raise ValueError("scores must not be empty")
    return float(np.exp2(values[0]))


def candidate_mass(scores: np.ndarray | list[float], budget: int) -> float:
    """Probability mass covered by the first ``budget`` candidates."""
    values = np.asarray(scores, dtype=float).reshape(-1)[: int(budget)]
    if values.size == 0:
        raise ValueError("no candidates available")
    return float(np.exp2(values).sum())


def cross_entropy_summary(
    model: Any,
    target_bits: np.ndarray | list,
) -> dict[str, float]:
    """Model cross-entropy on target attempts (an upper bound on conditional entropy).

    The per-bit value is ``-mean(log2 p_model(bit | parent/previous bits))``.
    The word value is the sum of those log-probabilities, i.e. the joint
    negative log-likelihood per word.  A model fitted on different users is an
    attacker predictor, not a proof of the target's conditional entropy.
    """
    components = model.log_prob_components(target_bits)
    if components.size == 0:
        raise ValueError("target_bits must not be empty")
    return {
        "mean_per_bit_cross_entropy_bits": float(-components.mean()),
        "joint_word_cross_entropy_bits": float(-components.sum(axis=1).mean()),
        "n_attempts": int(components.shape[0]),
        "n_bits": int(components.shape[1]),
    }


__all__ = [
    "MarginalModel",
    "ChowLiuModel",
    "TemplateModel",
    "RandomModel",
    "candidate_rank_map",
    "ranks_for_words",
    "success_flags",
    "guessing_summary",
    "top_candidate_confidence",
    "candidate_mass",
    "cross_entropy_summary",
    "guessing_min_entropy_upper_bound",
]
