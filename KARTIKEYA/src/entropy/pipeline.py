"""Computation pipeline for QPriv-ZTA Experiment E3 (entropy estimation).

The module deliberately keeps *measurement* separate from *reporting*.  It
consumes the frozen E1 dataset/split through the existing loaders, fits the
frozen E1 quantizer on enrolment only, and returns plain data frames that the
runner exports.

Scientific guard-rails enforced here
------------------------------------
* the quantizer uses enrolment attempts only; test attempts never set a
  threshold;
* attacker models are fitted on auxiliary users only, and a target user's
  test attempts are never part of any fitting corpus;
* marginal min-entropies are never summed and called joint entropy;
* plug-in joint entropy of a 31-bit word is reported next to its sample-size
  ceiling, not as a lower bound on the source;
* all population confidence intervals resample users, not attempts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

import numpy as np
import pandas as pd

from ..data_loader import feature_matrix
from ..metrics import bootstrap_ci
from ..fuzzy.quantizer import QuantizerSpec, fit_quantizer
from .dependence import (
    chow_liu_tree,
    consecutive_repeat_metrics,
    correlation_summary,
    feature_correlation_matrix,
    fisher_mean_correlation,
    pairwise_mutual_information,
    pearson_correlation,
    numerical_rank,
    condition_number,
)
from .guessing_model import (
    ChowLiuModel,
    MarginalModel,
    RandomModel,
    candidate_mass,
    candidate_rank_map,
    cross_entropy_summary,
    ranks_for_words,
)
from .joint_entropy import (
    joint_entropy_summary,
    words_to_integers,
)
from .marginal_entropy import (
    marginal_entropy_summary,
    min_entropy_from_p1,
    shannon_entropy_from_p1,
    validate_bit_matrix,
)
from .side_information import (
    build_scenario_model,
    quantize_with_thresholds,
)

SPLITS = ("enrolment", "validation", "test")
DEFAULT_SEED = 20241202


@dataclass
class Representation:
    """Frozen quantized view of the dataset for E3."""

    users: list[str]
    feature_names: list[str]
    templates: dict[str, np.ndarray]
    thresholds: dict[str, np.ndarray]
    bits: dict[str, dict[str, np.ndarray]]
    raw: dict[str, dict[str, np.ndarray]]
    sessions: dict[str, dict[str, np.ndarray]]
    reps: dict[str, dict[str, np.ndarray]]
    split_order: tuple[str, ...] = SPLITS

    def user_bits(self, user: str, split: str) -> np.ndarray:
        return self.bits[user][split]

    def stacked(self, split: str) -> tuple[np.ndarray, np.ndarray]:
        """Stack one split across users and return bits plus user labels."""
        chunks: list[np.ndarray] = []
        labels: list[np.ndarray] = []
        for user in self.users:
            chunk = self.bits[user][split]
            if chunk.size == 0:
                continue
            chunks.append(chunk)
            labels.append(np.repeat(user, chunk.shape[0]))
        if not chunks:
            return np.empty((0, len(self.feature_names)), dtype=np.uint8), np.empty(0, dtype=object)
        return np.vstack(chunks), np.concatenate(labels)


def build_representation(
    df: pd.DataFrame,
    feature_names: Sequence[str],
    config: Mapping[str, Any],
) -> Representation:
    """Fit the frozen primary quantizer per user and build all bit words."""
    quantizer_cfg = config["quantizer"]
    spec = QuantizerSpec(
        name=str(quantizer_cfg["primary"]),
        bit_rule=str(quantizer_cfg["bit_rule"]),
        majority_tie=int(quantizer_cfg["majority_tie"]),
    )
    if spec.bit_rule != "ge" or spec.majority_tie != 1:
        raise ValueError(
            "E3 must reuse the frozen E1 quantizer: bit_rule='ge', tie=1"
        )
    features = list(feature_names)
    users = sorted(df["subject_pseudonym"].unique())
    templates: dict[str, np.ndarray] = {}
    thresholds: dict[str, np.ndarray] = {}
    bits: dict[str, dict[str, np.ndarray]] = {}
    raw: dict[str, dict[str, np.ndarray]] = {}
    sessions: dict[str, dict[str, np.ndarray]] = {}
    reps: dict[str, dict[str, np.ndarray]] = {}

    for user in users:
        own = df[df["subject_pseudonym"] == user].copy()
        own = own.sort_values(["sessionIndex", "rep"], kind="stable")
        enrolment = own[own["split"] == "enrolment"]
        X_enrolment = feature_matrix(enrolment, features)
        quantizer = fit_quantizer(X_enrolment, spec)
        templates[user] = quantizer.template
        thresholds[user] = quantizer.thresholds_.copy()
        bits[user] = {}
        raw[user] = {}
        sessions[user] = {}
        reps[user] = {}
        for split in SPLITS:
            part = own[own["split"] == split]
            X = feature_matrix(part, features)
            bits[user][split] = quantizer.transform_bits(X)
            raw[user][split] = X.astype(float, copy=True)
            sessions[user][split] = part["sessionIndex"].to_numpy(dtype=int)
            reps[user][split] = part["rep"].to_numpy(dtype=int)
    return Representation(
        users=users,
        feature_names=features,
        templates=templates,
        thresholds=thresholds,
        bits=bits,
        raw=raw,
        sessions=sessions,
        reps=reps,
    )


# --------------------------------------------------------------------------- #
# Per-bit marginal entropy
# --------------------------------------------------------------------------- #
def bit_distribution_frame(
    representation: Representation,
    confidence: float = 0.95,
) -> pd.DataFrame:
    """One row per user x split x bit with counts and entropy estimates."""
    rows: list[dict[str, Any]] = []
    for user in representation.users:
        for split in SPLITS:
            array = representation.bits[user][split]
            summary = marginal_entropy_summary(array, confidence=confidence)
            for bit in range(array.shape[1]):
                rows.append(
                    {
                        "user_id": user,
                        "split": split,
                        "bit_index": bit,
                        "feature": representation.feature_names[bit],
                        "n_attempts": int(summary["n_observations"]),
                        "count_0": int(summary["count_0"][bit]),
                        "count_1": int(summary["count_1"][bit]),
                        "p0": float(summary["p0"][bit]),
                        "p1": float(summary["p1"][bit]),
                        "max_probability": float(summary["max_probability"][bit]),
                        "min_entropy_bits": float(summary["min_entropy_bits"][bit]),
                        "shannon_entropy_bits": float(summary["shannon_entropy_bits"][bit]),
                        "p1_ci_low": float(summary["p1_ci_low"][bit]),
                        "p1_ci_high": float(summary["p1_ci_high"][bit]),
                        "min_entropy_ci_low": float(summary["min_entropy_ci_low"][bit]),
                        "min_entropy_ci_high": float(summary["min_entropy_ci_high"][bit]),
                    }
                )
    return pd.DataFrame(rows)


def per_bit_entropy_frame(
    distribution: pd.DataFrame,
    representation: Representation,
    *,
    confidence: float = 0.95,
    n_resamples: int = 2000,
    seed: int = DEFAULT_SEED,
) -> pd.DataFrame:
    """Aggregate per-bit entropy across users and with pooled counts."""
    rows: list[dict[str, Any]] = []
    all_frames = []
    for split in SPLITS:
        frame = distribution[distribution["split"] == split].copy()
        frame["split"] = "all"
        all_frames.append(frame)
    work = pd.concat([distribution] + all_frames, ignore_index=True)

    for split in ("enrolment", "validation", "test", "all"):
        subset = work[work["split"] == split]
        for bit in range(len(representation.feature_names)):
            bit_rows = subset[subset["bit_index"] == bit]
            per_user_min = bit_rows["min_entropy_bits"].to_numpy(float)
            per_user_p1 = bit_rows["p1"].to_numpy(float)
            count_1 = float(bit_rows["count_1"].sum())
            count_n = float(bit_rows["n_attempts"].sum())
            pooled_p1 = count_1 / count_n
            pooled_min = float(min_entropy_from_p1(np.array([pooled_p1]))[0])
            pooled_shannon = float(
                shannon_entropy_from_p1(np.array([pooled_p1]))[0]
            )
            interval = bootstrap_ci(
                per_user_min,
                n_resamples=n_resamples,
                confidence=confidence,
                seed=seed + bit,
            )
            rows.append(
                {
                    "split": split,
                    "bit_index": bit,
                    "feature": representation.feature_names[bit],
                    "n_users": int(bit_rows["user_id"].nunique()),
                    "n_observations": int(count_n),
                    "pooled_p1": float(pooled_p1),
                    "pooled_min_entropy_bits": pooled_min,
                    "pooled_shannon_entropy_bits": pooled_shannon,
                    "mean_user_p1": float(per_user_p1.mean()),
                    "sd_user_p1": float(per_user_p1.std(ddof=1)),
                    "mean_user_min_entropy_bits": interval["mean"],
                    "min_entropy_user_ci_low": interval["ci_low"],
                    "min_entropy_user_ci_high": interval["ci_high"],
                    "sd_user_min_entropy_bits": float(per_user_min.std(ddof=1)),
                    "min_user_min_entropy_bits": float(per_user_min.min()),
                    "max_user_min_entropy_bits": float(per_user_min.max()),
                    "users_below_0_1_bits": int((per_user_min < 0.1).sum()),
                    "bootstrap_resamples": int(n_resamples),
                    "confidence": float(confidence),
                }
            )
    return pd.DataFrame(rows)


# --------------------------------------------------------------------------- #
# Per-user entropy and joint entropy
# --------------------------------------------------------------------------- #
def user_entropy_frame(
    representation: Representation,
    *,
    confidence: float = 0.95,
) -> pd.DataFrame:
    """Per-user entropy, predictability and stability measurements."""
    rows: list[dict[str, Any]] = []
    for user in representation.users:
        template = representation.templates[user]
        for split in SPLITS:
            array = representation.bits[user][split]
            if array.shape[0] == 0:
                continue
            marginal = marginal_entropy_summary(array, confidence=confidence)
            joint = joint_entropy_summary(array, bootstrap_resamples=0)
            hamming = np.count_nonzero(array != template, axis=1)
            exact = float(np.mean(np.all(array == template, axis=1)))
            row: dict[str, Any] = {
                "user_id": user,
                "split": split,
                "n_attempts": int(array.shape[0]),
                "n_bits": int(array.shape[1]),
                "template_ones": int(template.sum()),
                "template_is_constant": bool(np.all(template == template[0])),
                "mean_p1": float(marginal["p1"].mean()),
                "min_p1": float(marginal["p1"].min()),
                "max_p1": float(marginal["p1"].max()),
                "mean_marginal_min_entropy_bits": float(
                    marginal["min_entropy_bits"].mean()
                ),
                "sum_marginal_min_entropy_bits_descriptive": float(
                    marginal["min_entropy_bits"].sum()
                ),
                "sum_marginal_shannon_bits_upper_bound": float(
                    marginal["shannon_entropy_bits"].sum()
                ),
                "exact_template_match_rate": exact,
                "mean_hamming_to_template": float(hamming.mean()),
                "min_hamming_to_template": int(hamming.min()),
                "max_hamming_to_template": int(hamming.max()),
            }
            for key, value in joint.items():
                if isinstance(value, (int, float)):
                    row[f"joint_{key}"] = value
            if array.shape[0] >= 2:
                temporal = consecutive_repeat_metrics(array)
                row.update(
                    {
                        "consecutive_exact_match_rate": temporal[
                            "consecutive_exact_match_rate"
                        ],
                        "previous_attempt_bit_accuracy": temporal[
                            "previous_attempt_bit_accuracy"
                        ],
                        "consecutive_hamming_mean": temporal[
                            "consecutive_hamming_mean"
                        ],
                    }
                )
            rows.append(row)
    return pd.DataFrame(rows)


def joint_entropy_frame(
    representation: Representation,
    user_entropy: pd.DataFrame,
    *,
    n_resamples: int = 2000,
    confidence: float = 0.95,
    seed: int = DEFAULT_SEED,
) -> pd.DataFrame:
    """Joint-word entropy for pooled splits, per-user means and templates."""
    rows: list[dict[str, Any]] = []

    for split in SPLITS:
        bits, _labels = representation.stacked(split)
        summary = joint_entropy_summary(
            bits,
            bootstrap_resamples=n_resamples,
            confidence=confidence,
            seed=seed,
        )
        row = {
            "population": "pooled_attempts",
            "split": split,
            "n_units": int(bits.shape[0]),
            "ci_low": summary.get("plugin_shannon_ci_low", np.nan),
            "ci_high": summary.get("plugin_shannon_ci_high", np.nan),
            "note": (
                "All users' attempts pooled; bootstrap interval is conditional "
                "on the observed word support and excludes unseen 31-bit words."
            ),
        }
        for key, value in summary.items():
            if isinstance(value, (int, float)):
                row[key] = float(value)
        rows.append(row)

    for split in SPLITS:
        frame = user_entropy[user_entropy["split"] == split]
        for metric in (
            "n_distinct_words",
            "coverage",
            "plugin_shannon_bits",
            "miller_madow_bits",
            "chao_shen_bits",
            "plugin_min_entropy_bits",
            "marginal_shannon_sum_upper_bound_bits",
            "marginal_min_entropy_sum_bits",
        ):
            column = f"joint_{metric}"
            if column not in frame.columns:
                continue
            interval = bootstrap_ci(
                frame[column].to_numpy(float),
                n_resamples=n_resamples,
                confidence=confidence,
                seed=seed,
            )
            rows.append(
                {
                    "population": "per_user_mean",
                    "split": split,
                    "n_units": interval["n_users"],
                    "metric": metric,
                    "mean": interval["mean"],
                    "ci_low": interval["ci_low"],
                    "ci_high": interval["ci_high"],
                    "value": interval["mean"],
                    "bootstrap_resamples": int(n_resamples),
                    "confidence": float(confidence),
                    "note": (
                        "Mean of per-user values; percentile bootstrap "
                        "resamples users (not attempts)."
                    ),
                }
            )

    template_bits = np.vstack([representation.templates[u] for u in representation.users])
    summary = joint_entropy_summary(
        template_bits,
        bootstrap_resamples=n_resamples,
        confidence=confidence,
        seed=seed,
    )
    row = {
        "population": "enrolled_templates",
        "split": "enrolment",
        "n_units": int(template_bits.shape[0]),
        "ci_low": summary.get("plugin_shannon_ci_low", np.nan),
        "ci_high": summary.get("plugin_shannon_ci_high", np.nan),
        "note": (
            "One frozen template per user. All 51 are identical under the "
            "E1 quantizer; the estimate reflects template degeneracy, not "
            "cross-user biometric entropy."
        ),
    }
    for key, value in summary.items():
        if isinstance(value, (int, float)):
            row[key] = float(value)
    rows.append(row)
    return pd.DataFrame(rows)

# --------------------------------------------------------------------------- #
# Conditional entropy
# --------------------------------------------------------------------------- #
def _pair_counts(previous: np.ndarray, current: np.ndarray) -> tuple[dict[int, int], dict[tuple[int, int], int]]:
    prev_int = words_to_integers(previous)
    curr_int = words_to_integers(current)
    cond_counts: dict[int, int] = {}
    pair_counts: dict[tuple[int, int], int] = {}
    for p, c in zip(prev_int.tolist(), curr_int.tolist()):
        key = int(p)
        cond_counts[key] = cond_counts.get(key, 0) + 1
        pair = (key, int(c))
        pair_counts[pair] = pair_counts.get(pair, 0) + 1
    return cond_counts, pair_counts


def empirical_conditional_shannon(previous: np.ndarray, current: np.ndarray) -> dict[str, float]:
    """In-sample plug-in H(current | previous) in bits."""
    previous = validate_bit_matrix(previous)
    current = validate_bit_matrix(current)
    if previous.shape != current.shape:
        raise ValueError("previous and current must have the same shape")
    if previous.shape[0] == 0:
        raise ValueError("at least one pair is required")
    cond_counts, pair_counts = _pair_counts(previous, current)
    n = previous.shape[0]
    entropy = 0.0
    worst = 0.0
    for (p, _c), count in pair_counts.items():
        probability = count / cond_counts[p]
        entropy -= (count / n) * np.log2(probability)
        worst = max(worst, probability)
    return {
        "n_pairs": float(n),
        "conditional_shannon_bits": float(entropy),
        "conditional_min_entropy_worst_case_bits": float(-np.log2(worst)),
        "max_conditional_probability": float(worst),
    }


def per_bit_temporal_conditional(
    enrolment: np.ndarray,
    target: np.ndarray,
    *,
    smoothing: float = 1.0,
) -> dict[str, float]:
    """Cross-entropy of a per-bit P(bit_j | previous bit_j) model."""
    enrolment = validate_bit_matrix(enrolment)
    target = validate_bit_matrix(target)
    if enrolment.shape[0] < 2 or target.shape[0] < 2:
        raise ValueError("at least two consecutive attempts are required")
    if enrolment.shape[1] != target.shape[1]:
        raise ValueError("bit width mismatch")
    n_bits = enrolment.shape[1]
    per_bit = np.zeros(n_bits, dtype=float)
    for bit in range(n_bits):
        table = np.full((2, 2), float(smoothing), dtype=float)
        np.add.at(table, (enrolment[:-1, bit], enrolment[1:, bit]), 1.0)
        table /= table.sum(axis=1, keepdims=True)
        probabilities = table[target[:-1, bit], target[1:, bit]]
        per_bit[bit] = float(-np.mean(np.log2(probabilities)))
    return {
        "joint_word_cross_entropy_bits": float(per_bit.sum()),
        "mean_per_bit_cross_entropy_bits": float(per_bit.mean()),
        "n_pairs": float(target.shape[0] - 1),
    }


def _target_conditional_p1(
    aux_bits: np.ndarray,
    aux_templates: np.ndarray,
    target_template: np.ndarray,
    *,
    smoothing: float = 1.0,
) -> np.ndarray:
    """P(attempt bit=1 | target template bit) estimated from auxiliary users."""
    aux_bits = validate_bit_matrix(aux_bits)
    aux_templates = validate_bit_matrix(aux_templates)
    target = validate_bit_matrix(target_template).reshape(-1)
    if aux_bits.shape[1] != target.size or aux_templates.shape[1] != target.size:
        raise ValueError("bit width mismatch")
    p1 = np.empty(target.size, dtype=float)
    for bit in range(target.size):
        mask = aux_templates[:, bit] == target[bit]
        if not mask.any():
            mask = np.ones(aux_bits.shape[0], dtype=bool)
        values = aux_bits[mask, bit]
        p1[bit] = (values.sum() + smoothing) / (values.size + 2.0 * smoothing)
    return np.clip(p1, 1e-12, 1.0 - 1e-12)


def _model_conditional_row(
    model: Any,
    target_bits: np.ndarray,
    *,
    conditioning: str,
    user: str,
    n_conditioning: int,
    note: str,
) -> dict[str, Any]:
    summary = cross_entropy_summary(model, target_bits)
    return {
        "population": "user",
        "user_id": user,
        "conditioning": conditioning,
        "n_target": int(summary["n_attempts"]),
        "n_conditioning": int(n_conditioning),
        "joint_word_cross_entropy_bits": summary["joint_word_cross_entropy_bits"],
        "mean_per_bit_cross_entropy_bits": summary["mean_per_bit_cross_entropy_bits"],
        "conditional_shannon_bits": np.nan,
        "conditional_min_entropy_worst_case_bits": np.nan,
        "max_conditional_probability": np.nan,
        "coverage": np.nan,
        "note": note,
    }


def conditional_entropy_frame(
    representation: Representation,
    *,
    confidence: float = 0.95,
    n_resamples: int = 2000,
    seed: int = DEFAULT_SEED,
    smoothing: float = 1.0,
) -> pd.DataFrame:
    """Per-user and user-bootstrap conditional entropy estimates."""
    rows: list[dict[str, Any]] = []
    for user in representation.users:
        enrolment = representation.bits[user]["enrolment"]
        test = representation.bits[user]["test"]
        template = representation.templates[user]

        temporal = empirical_conditional_shannon(test[:-1], test[1:])
        rows.append(
            {
                "population": "user",
                "user_id": user,
                "conditioning": "previous_attempt_insample",
                "n_target": int(temporal["n_pairs"]),
                "n_conditioning": int(temporal["n_pairs"]),
                "joint_word_cross_entropy_bits": temporal["conditional_shannon_bits"],
                "mean_per_bit_cross_entropy_bits": temporal["conditional_shannon_bits"] / test.shape[1],
                "conditional_shannon_bits": temporal["conditional_shannon_bits"],
                "conditional_min_entropy_worst_case_bits": temporal[
                    "conditional_min_entropy_worst_case_bits"
                ],
                "max_conditional_probability": temporal["max_conditional_probability"],
                "coverage": 1.0,
                "note": (
                    "Plug-in H(word_t | word_{t-1}) on the target's own test "
                    "sequence; descriptive temporal predictability, not a model "
                    "fitted on target test for deployment."
                ),
            }
        )

        temporal_model = per_bit_temporal_conditional(
            enrolment, test, smoothing=smoothing
        )
        rows.append(
            {
                "population": "user",
                "user_id": user,
                "conditioning": "previous_attempt_enrolment_model",
                "n_target": int(temporal_model["n_pairs"]),
                "n_conditioning": int(enrolment.shape[0] - 1),
                "joint_word_cross_entropy_bits": temporal_model[
                    "joint_word_cross_entropy_bits"
                ],
                "mean_per_bit_cross_entropy_bits": temporal_model[
                    "mean_per_bit_cross_entropy_bits"
                ],
                "conditional_shannon_bits": np.nan,
                "conditional_min_entropy_worst_case_bits": np.nan,
                "max_conditional_probability": np.nan,
                "coverage": np.nan,
                "note": (
                    "Per-bit P(bit_j | previous bit_j) fitted on enrolment and "
                    "evaluated on test; sum is a factorised cross-entropy upper "
                    "bound on Shannon entropy."
                ),
            }
        )

        marginal_model = MarginalModel.fit(enrolment, smoothing=smoothing)
        rows.append(
            _model_conditional_row(
                marginal_model,
                test,
                conditioning="own_enrolment_marginal",
                user=user,
                n_conditioning=enrolment.shape[0],
                note=(
                    "Independent-bit model fitted on the target's own enrolment; "
                    "cross-entropy on test is an upper bound on Shannon entropy."
                ),
            )
        )

        own_tree = ChowLiuModel.fit(enrolment, smoothing=smoothing)
        rows.append(
            _model_conditional_row(
                own_tree,
                test,
                conditioning="own_enrolment_chow_liu",
                user=user,
                n_conditioning=enrolment.shape[0],
                note=(
                    "Chow-Liu tree fitted on the target's own enrolment; no test "
                    "attempt is used for fitting."
                ),
            )
        )

        others = [other for other in representation.users if other != user]
        aux_bits = np.vstack([representation.bits[other]["enrolment"] for other in others])
        aux_templates = np.vstack([representation.templates[other] for other in others])
        aux_template_rows = np.repeat(
            aux_templates,
            [representation.bits[other]["enrolment"].shape[0] for other in others],
            axis=0,
        )
        aux_tree = ChowLiuModel.fit(aux_bits, smoothing=smoothing)
        rows.append(
            _model_conditional_row(
                aux_tree,
                test,
                conditioning="auxiliary_users_chow_liu",
                user=user,
                n_conditioning=aux_bits.shape[0],
                note=(
                    "Chow-Liu tree fitted on the other 50 users' enrolment "
                    "attempts; target test attempts are excluded."
                ),
            )
        )

        template_p1 = _target_conditional_p1(
            aux_bits, aux_template_rows, template, smoothing=smoothing
        )
        template_model = MarginalModel(
            p1=template_p1,
            smoothing=smoothing,
            name="exposed_template",
        )
        rows.append(
            _model_conditional_row(
                template_model,
                test,
                conditioning="exposed_template_marginal",
                user=user,
                n_conditioning=aux_bits.shape[0],
                note=(
                    "Sensitivity: target template exposed; per-bit conditional "
                    "probabilities estimated from auxiliary users only."
                ),
            )
        )

    frame = pd.DataFrame(rows)

    aggregate_rows: list[dict[str, Any]] = []
    metrics = (
        "joint_word_cross_entropy_bits",
        "mean_per_bit_cross_entropy_bits",
        "conditional_shannon_bits",
        "conditional_min_entropy_worst_case_bits",
        "max_conditional_probability",
        "coverage",
    )
    for conditioning, group in frame.groupby("conditioning", sort=True):
        for metric in metrics:
            values = group[metric].to_numpy(float)
            finite = np.isfinite(values)
            if not finite.any():
                continue
            interval = bootstrap_ci(
                values[finite],
                n_resamples=n_resamples,
                confidence=confidence,
                seed=seed,
            )
            aggregate_rows.append(
                {
                    "population": "per_user_mean",
                    "user_id": "",
                    "conditioning": conditioning,
                    "n_target": int(group["n_target"].sum()),
                    "n_conditioning": int(group["n_conditioning"].sum()),
                    "metric": metric,
                    "value": interval["mean"],
                    "ci_low": interval["ci_low"],
                    "ci_high": interval["ci_high"],
                    "n_users": interval["n_users"],
                    "bootstrap_resamples": int(n_resamples),
                    "confidence": float(confidence),
                    "note": "Percentile bootstrap resamples users (not attempts).",
                }
            )

    long_rows: list[dict[str, Any]] = []
    for _, row in frame.iterrows():
        for metric in metrics:
            value = row[metric]
            if not pd.notna(value):
                continue
            long_rows.append(
                {
                    "population": "user",
                    "user_id": row["user_id"],
                    "conditioning": row["conditioning"],
                    "n_target": int(row["n_target"]),
                    "n_conditioning": int(row["n_conditioning"]),
                    "metric": metric,
                    "value": float(value),
                    "ci_low": np.nan,
                    "ci_high": np.nan,
                    "n_users": 1,
                    "bootstrap_resamples": 0,
                    "confidence": np.nan,
                    "note": row["note"],
                }
            )
    return pd.DataFrame(long_rows + aggregate_rows)


# --------------------------------------------------------------------------- #
# Correlation and dependence
# --------------------------------------------------------------------------- #
def correlation_outputs(
    representation: Representation,
    *,
    method: str = "spearman",
    threshold: float = 0.95,
    top_k: int = 10,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Bit-correlation, feature-correlation and dependence summaries."""
    test_arrays = [representation.bits[u]["test"] for u in representation.users]
    bit_matrices = [pearson_correlation(array) for array in test_arrays]
    mean_bit, _counts = fisher_mean_correlation(bit_matrices)
    pooled_bits, _labels = representation.stacked("test")
    pooled_bit = pearson_correlation(pooled_bits)

    mi_matrices = [pairwise_mutual_information(array) for array in test_arrays]
    mean_mi = np.nanmean(np.stack(mi_matrices), axis=0)
    pooled_mi = pairwise_mutual_information(pooled_bits)

    matrix_rows: list[dict[str, Any]] = []
    for population, matrix, mutual in (
        ("fisher_mean_users", mean_bit, mean_mi),
        ("pooled_attempts", pooled_bit, pooled_mi),
    ):
        for i in range(matrix.shape[0]):
            for j in range(i, matrix.shape[1]):
                matrix_rows.append(
                    {
                        "population": population,
                        "bit_i": i,
                        "bit_j": j,
                        "feature_i": representation.feature_names[i],
                        "feature_j": representation.feature_names[j],
                        "pearson_correlation": float(matrix[i, j]),
                        "mutual_information_bits": float(mutual[i, j]),
                    }
                )
    bit_frame = pd.DataFrame(matrix_rows)

    user_feature_matrices = []
    user_centred = []
    for user in representation.users:
        raw = representation.raw[user]["test"]
        user_feature_matrices.append(feature_correlation_matrix(raw, method=method))
        user_centred.append(raw - raw.mean(axis=0, keepdims=True))
    mean_feature, _ = fisher_mean_correlation(user_feature_matrices)
    all_raw = np.vstack([representation.raw[u]["test"] for u in representation.users])
    pooled_feature = feature_correlation_matrix(all_raw, method=method)
    centred = np.vstack(user_centred)

    feature_rows: list[dict[str, Any]] = []
    for population, matrix in (
        ("fisher_mean_users", mean_feature),
        ("pooled_attempts", pooled_feature),
    ):
        for i in range(matrix.shape[0]):
            for j in range(i, matrix.shape[1]):
                feature_rows.append(
                    {
                        "population": population,
                        "feature_i": representation.feature_names[i],
                        "feature_j": representation.feature_names[j],
                        "correlation": float(matrix[i, j]),
                        "abs_correlation": float(abs(matrix[i, j])),
                    }
                )
    feature_frame = pd.DataFrame(feature_rows)

    user_bit_summary = correlation_summary(mean_bit, threshold=threshold, top_k=top_k)
    pooled_bit_summary = correlation_summary(pooled_bit, threshold=threshold, top_k=top_k)
    feature_summary = correlation_summary(mean_feature, threshold=threshold, top_k=top_k)
    upper = np.triu_indices(pooled_bits.shape[1], k=1)
    mean_mi_pairs = mean_mi[upper]
    pooled_mi_pairs = pooled_mi[upper]
    marginal_entropy_total = float(
        shannon_entropy_from_p1(pooled_bits.mean(axis=0)).sum()
    )
    summary = {
        "method": method,
        "threshold": threshold,
        "within_user_bit_correlation": user_bit_summary,
        "pooled_bit_correlation": pooled_bit_summary,
        "feature_correlation": feature_summary,
        "mean_pairwise_mutual_information_bits": float(np.nanmean(mean_mi_pairs)),
        "max_pairwise_mutual_information_bits": float(np.nanmax(mean_mi_pairs)),
        "sum_pairwise_mutual_information_bits": float(np.nansum(mean_mi_pairs)),
        "pooled_mean_pairwise_mutual_information_bits": float(np.nanmean(pooled_mi_pairs)),
        "pooled_max_pairwise_mutual_information_bits": float(np.nanmax(pooled_mi_pairs)),
        "pooled_sum_pairwise_mutual_information_bits": float(np.nansum(pooled_mi_pairs)),
        "pooled_sum_marginal_shannon_bits": marginal_entropy_total,
        "raw_feature_matrix_rank": int(numerical_rank(all_raw)),
        "raw_feature_matrix_condition_number": float(condition_number(all_raw)),
        "user_centred_feature_matrix_rank": int(numerical_rank(centred)),
        "user_centred_feature_matrix_condition_number": float(condition_number(centred)),
        "n_features": int(all_raw.shape[1]),
    }
    residual_max = 0.0
    identity_count = 0
    names = representation.feature_names
    for base in range(0, len(names), 3):
        if base + 2 >= len(names):
            break
        h, dd, ud = names[base], names[base + 1], names[base + 2]
        if not (h.startswith("H.") and dd.startswith("DD.") and ud.startswith("UD.")):
            continue
        residual = all_raw[:, base + 1] - all_raw[:, base] - all_raw[:, base + 2]
        residual_max = max(residual_max, float(np.abs(residual).max()))
        if np.abs(residual).max() < 1e-9:
            identity_count += 1
    summary["linear_identity_count"] = int(identity_count)
    summary["linear_identity_max_abs_residual"] = residual_max
    return bit_frame, feature_frame, summary


# --------------------------------------------------------------------------- #
# Session stability
# --------------------------------------------------------------------------- #
def session_stability_frame(representation: Representation) -> pd.DataFrame:
    """Per-user, per-session agreement with the enrolled template."""
    rows: list[dict[str, Any]] = []
    for user in representation.users:
        template = representation.templates[user]
        for split in SPLITS:
            session_ids = representation.sessions[user][split]
            bits = representation.bits[user][split]
            for session in sorted(np.unique(session_ids)):
                mask = session_ids == session
                array = bits[mask]
                if array.shape[0] == 0:
                    continue
                agreement = (array == template).mean(axis=0)
                majority = (array.mean(axis=0) >= 0.5).astype(np.uint8)
                marginal = marginal_entropy_summary(array)
                rows.append(
                    {
                        "user_id": user,
                        "split": split,
                        "session_id": int(session),
                        "n_attempts": int(array.shape[0]),
                        "mean_template_agreement": float(agreement.mean()),
                        "min_bit_agreement": float(agreement.min()),
                        "bits_agreement_lt_0_8": int((agreement < 0.8).sum()),
                        "mean_hamming_to_template": float(
                            np.mean(np.count_nonzero(array != template, axis=1))
                        ),
                        "session_majority_hamming_to_template": int(
                            np.count_nonzero(majority != template)
                        ),
                        "session_majority_ones": int(majority.sum()),
                        "mean_p1": float(array.mean()),
                        "sum_marginal_min_entropy_bits_descriptive": float(
                            marginal["min_entropy_bits"].sum()
                        ),
                    }
                )
    return pd.DataFrame(rows)


def session_summary_frame(
    session_frame: pd.DataFrame,
    *,
    confidence: float = 0.95,
    n_resamples: int = 2000,
    seed: int = DEFAULT_SEED,
) -> pd.DataFrame:
    """Average session stability across users with user-level bootstrap CIs."""
    rows: list[dict[str, Any]] = []
    metrics = (
        "mean_template_agreement",
        "min_bit_agreement",
        "mean_hamming_to_template",
        "mean_p1",
        "sum_marginal_min_entropy_bits_descriptive",
    )
    for (split, session), group in session_frame.groupby(["split", "session_id"], sort=True):
        for metric in metrics:
            values = group[metric].to_numpy(float)
            interval = bootstrap_ci(
                values,
                n_resamples=n_resamples,
                confidence=confidence,
                seed=seed,
            )
            rows.append(
                {
                    "split": split,
                    "session_id": int(session),
                    "n_users": interval["n_users"],
                    "metric": metric,
                    "mean": interval["mean"],
                    "ci_low": interval["ci_low"],
                    "ci_high": interval["ci_high"],
                    "min_user": float(values.min()),
                    "max_user": float(values.max()),
                    "bootstrap_resamples": int(n_resamples),
                    "confidence": float(confidence),
                }
            )
    return pd.DataFrame(rows)

# --------------------------------------------------------------------------- #
# Auxiliary-data guessing experiment
# --------------------------------------------------------------------------- #
def auxiliary_corpus(
    representation: Representation,
    target_user: str,
    *,
    split: str = "enrolment",
) -> dict[str, Any]:
    """Return every auxiliary user's view, proven to exclude the target."""
    if target_user not in representation.users:
        raise ValueError(f"Unknown target user: {target_user}")
    others = [user for user in representation.users if user != target_user]
    if not others:
        raise ValueError("At least one auxiliary user is required")
    bits = np.vstack([representation.bits[user][split] for user in others])
    raw = np.vstack([representation.raw[user][split] for user in others])
    templates = np.vstack([representation.templates[user] for user in others])
    counts = [representation.bits[user][split].shape[0] for user in others]
    template_rows = np.repeat(templates, counts, axis=0)
    sessions = np.concatenate([representation.sessions[user][split] for user in others])
    reps = np.concatenate([representation.reps[user][split] for user in others])
    if target_user in others:
        raise AssertionError("Target user leaked into the auxiliary corpus")
    return {
        "users": others,
        "bits": bits,
        "raw": raw,
        "templates": templates,
        "template_rows": template_rows,
        "sessions": sessions,
        "reps": reps,
        "target_test_attempts_used_in_fit": 0,
    }


def fit_guessing_model(
    representation: Representation,
    scenario: str,
    target_kind: str,
    target_user: str,
    config: Mapping[str, Any],
) -> tuple[Any, dict[str, Any]]:
    """Fit one frozen attacker model without using any target test attempt."""
    if target_kind not in ("attempt", "template"):
        raise ValueError("target_kind must be 'attempt' or 'template'")
    guess_cfg = config["guess"]
    smoothing = float(guess_cfg["smoothing"])
    aux = auxiliary_corpus(representation, target_user, split="enrolment")
    target_template = representation.templates[target_user]
    metadata = {
        "scenario": scenario,
        "target_kind": target_kind,
        "aux_users": int(len(aux["users"])),
        "aux_attempts": int(aux["bits"].shape[0]),
        "aux_templates": int(aux["templates"].shape[0]),
        "target_test_attempts_used_in_fit": 0,
        "fitting_split": "auxiliary users' enrolment",
    }

    if scenario == "S0_aux_only":
        corpus = aux["bits"] if target_kind == "attempt" else aux["templates"]
        model = ChowLiuModel.fit(
            corpus,
            smoothing=smoothing,
            name=f"{scenario}::chow_liu",
        )
        metadata["model"] = "chow_liu"
        metadata["fitting_rows"] = int(corpus.shape[0])
        return model, metadata

    if scenario == "S3_target_template":
        if target_kind != "attempt":
            raise ValueError("S3_target_template applies only to attempt targets")
        p1 = _target_conditional_p1(
            aux["bits"],
            aux["template_rows"],
            target_template,
            smoothing=smoothing,
        )
        model = MarginalModel(
            p1=p1,
            smoothing=smoothing,
            name=f"{scenario}::template_conditional",
        )
        metadata["model"] = "template_conditional_marginal"
        metadata["fitting_rows"] = int(aux["bits"].shape[0])
        return model, metadata

    if scenario == "S1_public_quantizer":
        under_target = quantize_with_thresholds(
            aux["raw"], representation.thresholds[target_user]
        )
        model = build_scenario_model(
            scenario,
            target_kind=target_kind,
            aux_bits=aux["bits"],
            aux_bits_under_target=under_target,
            smoothing=smoothing,
        )
        metadata["model"] = "marginal_under_target_thresholds"
        metadata["fitting_rows"] = int(under_target.shape[0])
        return model, metadata

    if scenario == "S2_task_metadata":
        model = build_scenario_model(
            scenario,
            target_kind=target_kind,
            aux_bits=aux["bits"],
            feature_names=representation.feature_names,
            schema_shrinkage=float(guess_cfg["schema_shrinkage"]),
            smoothing=smoothing,
        )
        metadata["model"] = "schema_shrunk_marginal"
        metadata["fitting_rows"] = int(aux["bits"].shape[0])
        return model, metadata

    if scenario == "R_random":
        if target_kind == "template":
            # The random baseline is independent of the representation.
            model = RandomModel(
                n_bits=int(len(representation.feature_names)),
                seed=int(config["entropy"]["bootstrap_seed"]),
            )
        else:
            model = RandomModel(
                n_bits=int(len(representation.feature_names)),
                seed=int(config["entropy"]["bootstrap_seed"]),
            )
        metadata["model"] = "uniform_random"
        metadata["fitting_rows"] = 0
        return model, metadata

    raise ValueError(f"Unknown guessing scenario: {scenario}")


def _raw_guessing_rows(
    representation: Representation,
    scenario: str,
    target_kind: str,
    target_user: str,
    ranks: np.ndarray,
    confidences: np.ndarray,
    top1_confidence: float,
    mass: float,
    budgets: Sequence[int],
    sessions: np.ndarray,
    reps: np.ndarray,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for index, rank in enumerate(ranks):
        found = bool(np.isfinite(rank))
        row: dict[str, Any] = {
            "scenario": scenario,
            "target_kind": target_kind,
            "user_id": target_user,
            "attempt_index": int(index),
            "session_id": int(sessions[index]),
            "rep": int(reps[index]),
            "true_word_rank": float(rank) if found else np.nan,
            "found": int(found),
            "matched_confidence": float(confidences[index]) if found else np.nan,
            "top1_confidence": float(top1_confidence),
            "candidate_mass_at_max_budget": float(mass),
        }
        for budget in budgets:
            row[f"success_at_{int(budget)}"] = int(found and rank <= int(budget))
        rows.append(row)
    return rows


def run_guessing_experiment(
    representation: Representation,
    config: Mapping[str, Any],
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Run every documented scenario at the frozen budgets.

    Returns ``(raw_scores, summary, metadata)``.  The summary contains both
    per-user and user-bootstrap aggregate rows.  Raw scores contain one row per
    target attempt, with rank, found flag, confidence and budget outcomes.
    """
    guess_cfg = config["guess"]
    budgets = sorted(int(value) for value in guess_cfg["budgets"])
    max_budget = int(guess_cfg["max_budget"])
    if max_budget != budgets[-1]:
        raise ValueError("guess.max_budget must equal the largest budget")
    scenarios = [str(name) for name in guess_cfg["scenarios"]]
    if bool(guess_cfg.get("random_baseline", False)):
        scenarios.append("R_random")
    confidence = float(config["entropy"]["confidence_level"])
    n_resamples = int(config["entropy"]["bootstrap_resamples"])
    seed = int(config["entropy"]["bootstrap_seed"])

    raw_rows: list[dict[str, Any]] = []
    summary_rows: list[dict[str, Any]] = []
    leakage_records: list[dict[str, Any]] = []

    for scenario in scenarios:
        for target_kind in ("template", "attempt"):
            if scenario == "S3_target_template" and target_kind == "template":
                continue
            per_user: list[dict[str, Any]] = []
            for user in representation.users:
                model, metadata = fit_guessing_model(
                    representation, scenario, target_kind, user, config
                )
                candidates, scores = model.top_candidates(max_budget)
                rank_map = candidate_rank_map(candidates)
                if target_kind == "template":
                    target_bits = representation.templates[user].reshape(1, -1)
                    sessions = np.array([0], dtype=int)
                    reps = np.array([0], dtype=int)
                else:
                    target_bits = representation.bits[user]["test"]
                    sessions = representation.sessions[user]["test"]
                    reps = representation.reps[user]["test"]
                ranks = ranks_for_words(target_bits, rank_map)
                found = np.isfinite(ranks)
                confidences = np.full(ranks.shape, np.nan, dtype=float)
                if found.any():
                    indices = ranks[found].astype(int) - 1
                    confidences[found] = np.exp2(scores[indices])
                top1 = float(np.exp2(scores[0]))
                mass = float(candidate_mass(scores, max_budget))
                raw_rows.extend(
                    _raw_guessing_rows(
                        representation,
                        scenario,
                        target_kind,
                        user,
                        ranks,
                        confidences,
                        top1,
                        mass,
                        budgets,
                        sessions,
                        reps,
                    )
                )
                leakage_records.append(
                    {
                        "scenario": scenario,
                        "target_kind": target_kind,
                        "user_id": user,
                        "aux_users": metadata["aux_users"],
                        "target_test_attempts_used_in_fit": metadata[
                            "target_test_attempts_used_in_fit"
                        ],
                    }
                )
                user_row: dict[str, Any] = {
                    "population": "user",
                    "scenario": scenario,
                    "target_kind": target_kind,
                    "user_id": user,
                    "n_attempts": int(ranks.size),
                    "n_found": int(found.sum()),
                    "found_rate": float(found.mean()),
                    "top1_rate": float(np.mean(ranks == 1)),
                    "mean_rank_found": float(ranks[found].mean()) if found.any() else np.nan,
                    "median_rank_found": float(np.median(ranks[found])) if found.any() else np.nan,
                    "min_rank_found": float(ranks[found].min()) if found.any() else np.nan,
                    "max_rank_found": float(ranks[found].max()) if found.any() else np.nan,
                    "matched_confidence_mean": (
                        float(confidences[found].mean()) if found.any() else np.nan
                    ),
                    "top1_confidence": top1,
                    "candidate_mass_at_max_budget": mass,
                    "model": metadata["model"],
                    "aux_users": metadata["aux_users"],
                    "aux_attempts": metadata["aux_attempts"],
                    "target_test_attempts_used_in_fit": metadata[
                        "target_test_attempts_used_in_fit"
                    ],
                }
                for budget in budgets:
                    count = int(np.sum(found & (ranks <= budget)))
                    user_row[f"successes_at_{budget}"] = count
                    user_row[f"success_rate_at_{budget}"] = count / ranks.size
                per_user.append(user_row)

            frame = pd.DataFrame(per_user)
            summary_rows.extend(per_user)
            for budget in budgets:
                rates = frame[f"success_rate_at_{budget}"].to_numpy(float)
                interval = bootstrap_ci(
                    rates,
                    n_resamples=n_resamples,
                    confidence=confidence,
                    seed=seed,
                )
                successes = int(frame[f"successes_at_{budget}"].sum())
                attempts = int(frame["n_attempts"].sum())
                pooled_rate = successes / attempts
                upper = (
                    float(np.log2(budget / pooled_rate))
                    if successes > 0
                    else np.nan
                )
                summary_rows.append(
                    {
                        "population": "per_user_mean",
                        "scenario": scenario,
                        "target_kind": target_kind,
                        "user_id": "",
                        "n_users": interval["n_users"],
                        "n_attempts": attempts,
                        "n_found": int(frame["n_found"].sum()),
                        "budget": int(budget),
                        "successes": successes,
                        "pooled_success_rate": pooled_rate,
                        "mean_user_success_rate": interval["mean"],
                        "ci_low": interval["ci_low"],
                        "ci_high": interval["ci_high"],
                        "min_user_success_rate": float(rates.min()),
                        "median_user_success_rate": float(np.median(rates)),
                        "max_user_success_rate": float(rates.max()),
                        "mean_found_rate": float(frame["found_rate"].mean()),
                        "mean_top1_rate": float(frame["top1_rate"].mean()),
                        "mean_rank_found": float(frame["mean_rank_found"].mean()),
                        "mean_matched_confidence": float(
                            frame["matched_confidence_mean"].mean()
                        ),
                        "mean_top1_confidence": float(frame["top1_confidence"].mean()),
                        "mean_candidate_mass_at_max_budget": float(
                            frame["candidate_mass_at_max_budget"].mean()
                        ),
                        "guessing_min_entropy_upper_bound_bits": upper,
                        "bootstrap_resamples": int(n_resamples),
                        "confidence": float(confidence),
                        "note": (
                            "Mean user success rate with percentile bootstrap "
                            "over users; guessing bound is an upper bound, not "
                            "an entropy estimate."
                        ),
                    }
                )

    raw = pd.DataFrame(raw_rows)
    summary = pd.DataFrame(summary_rows)
    leakage = {
        "records": len(leakage_records),
        "max_target_test_attempts_used_in_fit": int(
            max(record["target_test_attempts_used_in_fit"] for record in leakage_records)
        ),
        "aux_users_min": int(min(record["aux_users"] for record in leakage_records)),
    }
    return raw, summary, leakage


# --------------------------------------------------------------------------- #
# Aggregate metrics
# --------------------------------------------------------------------------- #
def aggregate_metrics_frame(
    representation: Representation,
    user_entropy: pd.DataFrame,
    joint_entropy: pd.DataFrame,
    conditional: pd.DataFrame,
    correlation_summary: Mapping[str, Any],
    session_frame: pd.DataFrame,
    guessing: pd.DataFrame,
    *,
    confidence: float = 0.95,
    n_resamples: int = 2000,
    seed: int = DEFAULT_SEED,
) -> pd.DataFrame:
    """Long-format headline metrics with user-level bootstrap intervals."""
    rows: list[dict[str, Any]] = []

    def add(
        metric: str,
        values: np.ndarray | list[float] | float,
        *,
        population: str = "per_user_mean",
        note: str = "",
        ci: bool = True,
    ) -> None:
        array = np.asarray(values, dtype=float).reshape(-1)
        array = array[np.isfinite(array)]
        row: dict[str, Any] = {
            "metric": metric,
            "population": population,
            "value": np.nan,
            "ci_low": np.nan,
            "ci_high": np.nan,
            "n_users": int(array.size),
            "bootstrap_resamples": 0,
            "confidence": np.nan,
            "note": note,
        }
        if array.size == 0:
            rows.append(row)
            return
        if ci and array.size > 1:
            interval = bootstrap_ci(
                array,
                n_resamples=n_resamples,
                confidence=confidence,
                seed=seed,
            )
            row.update(
                {
                    "value": interval["mean"],
                    "ci_low": interval["ci_low"],
                    "ci_high": interval["ci_high"],
                    "bootstrap_resamples": int(n_resamples),
                    "confidence": float(confidence),
                }
            )
        else:
            row["value"] = float(array.mean())
        rows.append(row)

    test_users = user_entropy[user_entropy["split"] == "test"]
    add("n_users", float(len(representation.users)), population="dataset", ci=False)
    add(
        "n_attempts_total",
        float(sum(representation.bits[u][s].shape[0] for u in representation.users for s in SPLITS)),
        population="dataset",
        ci=False,
    )
    add("n_features", float(len(representation.feature_names)), population="dataset", ci=False)

    add(
        "mean_marginal_min_entropy_bits_test",
        test_users["mean_marginal_min_entropy_bits"],
        note="Mean over the 31 bits of the binary marginal min-entropy, then over users.",
    )
    add(
        "sum_marginal_min_entropy_bits_test_descriptive",
        test_users["sum_marginal_min_entropy_bits_descriptive"],
        note="Descriptive per-bit total only; NOT joint min-entropy.",
    )
    add(
        "sum_marginal_shannon_bits_test_upper_bound",
        test_users["sum_marginal_shannon_bits_upper_bound"],
        note="Valid upper bound on joint Shannon entropy (and joint min-entropy).",
    )
    for metric in ("plugin_shannon_bits", "miller_madow_bits", "chao_shen_bits", "plugin_min_entropy_bits"):
        add(
            f"joint_{metric}_test_user_mean",
            test_users[f"joint_{metric}"],
            note=(
                "Per-user estimate; finite-sample plug-in values are limited by "
                "the 200 test attempts per user."
            ),
        )
    add(
        "pooled_distinct_words_test",
        float(
            joint_entropy[
                (joint_entropy["population"] == "pooled_attempts")
                & (joint_entropy["split"] == "test")
            ]["n_distinct_words"].iloc[0]
        ),
        population="pooled_attempts",
        ci=False,
    )
    add(
        "pooled_plugin_shannon_bits_test",
        float(
            joint_entropy[
                (joint_entropy["population"] == "pooled_attempts")
                & (joint_entropy["split"] == "test")
            ]["plugin_shannon_bits"].iloc[0]
        ),
        population="pooled_attempts",
        ci=False,
        note="Plug-in value; cannot exceed log2(n) and is not a source entropy bound.",
    )

    template_row = joint_entropy[joint_entropy["population"] == "enrolled_templates"].iloc[0]
    add(
        "template_distinct_words",
        float(template_row["n_distinct_words"]),
        population="templates",
        ci=False,
    )
    add(
        "template_plugin_shannon_bits",
        float(template_row["plugin_shannon_bits"]),
        population="templates",
        ci=False,
        note="All 51 enrolled templates are identical under the frozen quantizer.",
    )
    add(
        "template_plugin_min_entropy_bits",
        float(template_row["plugin_min_entropy_bits"]),
        population="templates",
        ci=False,
    )

    within = correlation_summary["within_user_bit_correlation"]
    pooled = correlation_summary["pooled_bit_correlation"]
    add("within_user_bit_mean_abs_correlation", within["mean_abs"], population="bits", ci=False)
    add("within_user_bit_max_abs_correlation", within["max_abs"], population="bits", ci=False)
    add("pooled_bit_mean_abs_correlation", pooled["mean_abs"], population="bits", ci=False)
    add(
        "mean_pairwise_mutual_information_bits",
        correlation_summary["mean_pairwise_mutual_information_bits"],
        population="bits",
        ci=False,
    )
    add(
        "max_pairwise_mutual_information_bits",
        correlation_summary["max_pairwise_mutual_information_bits"],
        population="bits",
        ci=False,
    )
    add(
        "sum_pairwise_mutual_information_bits",
        correlation_summary["sum_pairwise_mutual_information_bits"],
        population="bits",
        ci=False,
    )
    add(
        "feature_mean_abs_correlation",
        correlation_summary["feature_correlation"]["mean_abs"],
        population="features",
        ci=False,
    )
    add(
        "feature_max_abs_correlation",
        correlation_summary["feature_correlation"]["max_abs"],
        population="features",
        ci=False,
    )
    add(
        "feature_linear_identity_count",
        correlation_summary["linear_identity_count"],
        population="features",
        ci=False,
    )
    add(
        "raw_feature_matrix_rank",
        correlation_summary["raw_feature_matrix_rank"],
        population="features",
        ci=False,
    )
    add(
        "user_centred_feature_matrix_rank",
        correlation_summary["user_centred_feature_matrix_rank"],
        population="features",
        ci=False,
    )

    for metric in ("consecutive_exact_match_rate", "previous_attempt_bit_accuracy", "consecutive_hamming_mean"):
        add(f"temporal_{metric}_test", test_users[metric], note="Chronological test attempts.")

    # Conditional entropy population rows.
    for _, row in conditional[conditional["population"] == "per_user_mean"].iterrows():
        add(
            f"conditional_{row['conditioning']}_{row['metric']}",
            float(row["value"]),
            population="per_user_mean",
            note=str(row["note"]),
        )

    # Session stability: spread across sessions for the test split.
    test_sessions = session_frame[session_frame["split"] == "test"]
    for metric in ("mean_template_agreement", "mean_hamming_to_template"):
        values = test_sessions.groupby("session_id")[metric].mean().to_numpy(float)
        add(
            f"test_session_{metric}_spread",
            float(values.max() - values.min()),
            population="sessions",
            ci=False,
            note="Range across sessions 5-8 of the user-averaged value.",
        )

    # Guessing results.
    aggregate_guess = guessing[guessing["population"] == "per_user_mean"]
    for _, row in aggregate_guess.iterrows():
        label = f"guess_{row['scenario']}_{row['target_kind']}_success_rate_at_{int(row['budget'])}"
        add(
            label,
            [float(row["mean_user_success_rate"])],
            population="per_user_mean",
            ci=False,
            note=(
                f"Pooled success={int(row['successes'])}/{int(row['n_attempts'])}; "
                f"user-bootstrap 95% CI [{row['ci_low']:.4f}, {row['ci_high']:.4f}]."
            ),
        )
        add(
            f"guess_{row['scenario']}_{row['target_kind']}_pooled_success_rate_at_{int(row['budget'])}",
            float(row["pooled_success_rate"]),
            population="pooled_attempts",
            ci=False,
        )
        if pd.notna(row["guessing_min_entropy_upper_bound_bits"]):
            add(
                f"guess_{row['scenario']}_{row['target_kind']}_min_entropy_upper_bound_at_{int(row['budget'])}",
                float(row["guessing_min_entropy_upper_bound_bits"]),
                population="upper_bound",
                ci=False,
                note="Valid min-entropy upper bound from budgeted guessing success.",
            )

    # Side-information deltas on attempt targets.
    for budget in (1000, 10000):
        base = aggregate_guess[
            (aggregate_guess["scenario"] == "S0_aux_only")
            & (aggregate_guess["target_kind"] == "attempt")
            & (aggregate_guess["budget"] == budget)
        ]
        if base.empty:
            continue
        base_rate = float(base["mean_user_success_rate"].iloc[0])
        for scenario in ("S1_public_quantizer", "S2_task_metadata", "S3_target_template"):
            candidate = aggregate_guess[
                (aggregate_guess["scenario"] == scenario)
                & (aggregate_guess["target_kind"] == "attempt")
                & (aggregate_guess["budget"] == budget)
            ]
            if candidate.empty:
                continue
            delta = float(candidate["mean_user_success_rate"].iloc[0]) - base_rate
            add(
                f"side_info_delta_{scenario}_at_{budget}",
                delta,
                population="per_user_mean",
                ci=False,
                note="Change in mean user success rate relative to S0 baseline.",
            )

    add(
        "bootstrap_method",
        float(n_resamples),
        population="metadata",
        ci=False,
        note="Percentile bootstrap over users; "
        f"confidence={confidence}; seed={seed}.",
    )
    return pd.DataFrame(rows)
