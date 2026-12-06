"""Figures for QPriv-ZTA E4 (helper-data leakage).

Every panel plots values measured by the E4 pipeline.  No estimator is fitted
and no synthetic value is drawn.  PNGs are written headless at 200 dpi,
matching the E1/E2/E3 figure style.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ACCENT = "#1f4e79"
BASELINE = "#1f77b4"
HELPER = "#c0392b"
COMMITMENT = "#d97706"
COMPROMISED = "#6a1b9a"
LINK = "#2e7d32"
REFERENCE = "#6c757d"

SCENARIO_COLORS = {
    "A": BASELINE,
    "B": "#0f9d9d",
    "C": HELPER,
    "D": COMMITMENT,
    "D_compromised": COMPROMISED,
}
SCENARIO_LABELS = {
    "A": "A: auxiliary only",
    "B": "B: + public quantizer",
    "C": "C: + helper data P",
    "D": "D: + commitment C",
    "D_compromised": "D*: + device secret s",
}


def _save(fig: plt.Figure, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(fig)
    return path


def plot_attacker_view_comparison(
    scenario_headline: pd.DataFrame, path: Path
) -> Path:
    """Attempt success@1000 and template success@1 for each attacker view."""
    scenarios = ["A", "B", "C", "D", "D_compromised"]
    attempt = []
    template = []
    for scenario in scenarios:
        rows = scenario_headline[
            (scenario_headline["scenario"] == scenario)
            & (scenario_headline["target_kind"] == "attempt")
        ]
        if not rows.empty:
            if "success_at_1000" in rows.columns:
                attempt.append(float(rows["success_at_1000"].iloc[0]))
            elif "budget" in rows.columns:
                r = rows[rows["budget"] == 1000]
                attempt.append(float(r["pooled_success_rate"].iloc[0]) if not r.empty else np.nan)
            else:
                attempt.append(np.nan)
        else:
            attempt.append(np.nan)
        rows_t = scenario_headline[
            (scenario_headline["scenario"] == scenario)
            & (scenario_headline["target_kind"] == "template")
        ]
        if not rows_t.empty:
            if "success_at_1" in rows_t.columns:
                template.append(float(rows_t["success_at_1"].iloc[0]))
            elif "budget" in rows_t.columns:
                r = rows_t[rows_t["budget"] == 1]
                template.append(float(r["pooled_success_rate"].iloc[0]) if not r.empty else np.nan)
            else:
                template.append(np.nan)
        else:
            template.append(np.nan)

    x = np.arange(len(scenarios))
    width = 0.38
    fig, ax = plt.subplots(figsize=(9.6, 5.0))
    ax.bar(
        x - width / 2,
        attempt,
        width,
        color=[SCENARIO_COLORS[s] for s in scenarios],
        edgecolor="black",
        linewidth=0.6,
        label="Fresh attempt success@1000",
    )
    ax.bar(
        x + width / 2,
        template,
        width,
        color=[SCENARIO_COLORS[s] for s in scenarios],
        edgecolor="black",
        linewidth=0.6,
        alpha=0.45,
        hatch="//",
        label="Enrolled template success@1",
    )
    ax.set_xticks(x)
    ax.set_xticklabels([SCENARIO_LABELS[s] for s in scenarios], rotation=12, ha="right")
    ax.set_ylim(0.0, 1.05)
    ax.set_ylabel("Success rate")
    ax.set_title(
        "E4 attacker-view comparison (frozen quantizer: all templates identical)"
    )
    ax.grid(axis="y", alpha=0.3)
    ax.legend(loc="lower right", fontsize=9)
    return _save(fig, path)


def plot_guessing_success_comparison(
    scenario_aggregate: pd.DataFrame, path: Path
) -> Path:
    """Pooled fresh-attempt success versus candidate budget for A-D*."""
    fig, ax = plt.subplots(figsize=(8.6, 5.2))
    for scenario in ["A", "B", "C", "D", "D_compromised"]:
        rows = scenario_aggregate[
            (scenario_aggregate["scenario"] == scenario)
            & (scenario_aggregate["target_kind"] == "attempt")
            & (scenario_aggregate["budget"] > 0)
        ].sort_values("budget")
        if rows.empty:
            continue
        ax.plot(
            rows["budget"],
            rows["pooled_success_rate"],
            marker="o",
            color=SCENARIO_COLORS[scenario],
            label=SCENARIO_LABELS[scenario],
        )
        ax.fill_between(
            rows["budget"].astype(float),
            rows["ci_low"].astype(float),
            rows["ci_high"].astype(float),
            color=SCENARIO_COLORS[scenario],
            alpha=0.10,
        )
    ax.set_xscale("log")
    ax.set_xlabel("Candidate budget (guesses)")
    ax.set_ylabel("Pooled success rate")
    ax.set_ylim(0.0, 1.05)
    ax.set_title("E4 fresh-attempt guessing success by attacker view")
    ax.grid(alpha=0.3)
    ax.legend(fontsize=8)
    return _save(fig, path)


def _roc_points(labels: np.ndarray, scores: np.ndarray) -> tuple[np.ndarray, np.ndarray, float]:
    """Empirical ROC points and rank AUC, with ties handled conservatively."""
    y = np.asarray(labels, dtype=int)
    s = np.asarray(scores, dtype=float)
    order = np.argsort(-s, kind="stable")
    y = y[order]
    s = s[order]
    thresholds = np.unique(s)[::-1]
    tprs = [0.0]
    fprs = [0.0]
    positives = max(int(y.sum()), 1)
    negatives = max(int((1 - y).sum()), 1)
    for threshold in thresholds:
        predicted = s >= threshold
        tp = int(np.sum(predicted & (y == 1)))
        fp = int(np.sum(predicted & (y == 0)))
        tprs.append(tp / positives)
        fprs.append(fp / negatives)
    tprs.append(1.0)
    fprs.append(1.0)
    # Rank-based AUC.
    order_asc = np.argsort(s, kind="stable")
    ranks = np.empty(s.size, dtype=float)
    ranks[order_asc] = np.arange(1, s.size + 1, dtype=float)
    unique, inverse, counts = np.unique(s, return_inverse=True, return_counts=True)
    for index, count in enumerate(counts):
        if count > 1:
            mask = inverse == index
            ranks[mask] = ranks[mask].mean()
    n_pos = int(y.sum())
    n_neg = int(s.size - n_pos)
    if n_pos == 0 or n_neg == 0:
        auc = float("nan")
    else:
        auc = float(
            (ranks[y == 1].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)
        )
    return np.asarray(fprs), np.asarray(tprs), auc


def plot_linkability_roc(pair_features: pd.DataFrame, path: Path) -> Path:
    """ROC for same-user versus different-user helper-record pairs."""
    fpr, tpr, auc = _roc_points(
        pair_features["same_user"].to_numpy(),
        pair_features["link_score"].to_numpy(),
    )
    fig, ax = plt.subplots(figsize=(5.8, 5.4))
    ax.plot([0, 1], [0, 1], linestyle="--", color=REFERENCE, label="Chance")
    ax.step(fpr, tpr, where="post", color=LINK, linewidth=2.0, label="Helper-record link score")
    ax.scatter(fpr, tpr, color=LINK, s=18, zorder=3)
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.0)
    ax.set_xlabel("False-link rate (different user)")
    ax.set_ylabel("True-link rate (same user)")
    ax.set_title(f"E4 linkability ROC (rank AUC = {auc:.3f})")
    ax.grid(alpha=0.3)
    ax.legend(loc="lower right", fontsize=9)
    return _save(fig, path)


def plot_linkability_confusion_matrix(
    link_aggregate: pd.DataFrame, path: Path
) -> Path:
    """Balanced confusion matrix for the independent-enrolment condition."""
    rows = link_aggregate[
        (link_aggregate["condition"] == "independent")
        & (link_aggregate["population"] == "balanced")
    ]
    if rows.empty:
        rows = link_aggregate[link_aggregate["population"] == "balanced"]
    row = rows.iloc[0]
    matrix = np.array(
        [[int(row["tn"]), int(row["fp"])], [int(row["fn"]), int(row["tp"])]],
        dtype=int,
    )
    fig, ax = plt.subplots(figsize=(5.4, 4.8))
    image = ax.imshow(matrix, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(
                j,
                i,
                str(matrix[i, j]),
                ha="center",
                va="center",
                color="white" if matrix[i, j] > matrix.max() / 2 else "black",
                fontsize=13,
            )
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Predicted different", "Predicted same"])
    ax.set_yticklabels(["Different user", "Same user"])
    ax.set_title("E4 balanced linkability confusion matrix")
    fig.colorbar(image, ax=ax, fraction=0.046, pad=0.04)
    return _save(fig, path)


def plot_entropy_comparison(entropy_comparison: pd.DataFrame, path: Path) -> Path:
    """E4 measured entropy quantities against the E3 reported reference."""
    frame = entropy_comparison.dropna(subset=["e4_value"]).copy()
    if frame.empty:
        fig, ax = plt.subplots(figsize=(7.0, 4.2))
        ax.text(0.5, 0.5, "No comparable entropy rows", ha="center", va="center")
        ax.axis("off")
        return _save(fig, path)
    labels = frame["e4_metric"].tolist()
    x = np.arange(len(frame))
    width = 0.38
    fig, ax = plt.subplots(figsize=(10.2, 5.2))
    ax.bar(
        x - width / 2,
        frame["e4_value"].astype(float),
        width,
        color=ACCENT,
        edgecolor="black",
        linewidth=0.6,
        label="E4 measured",
    )
    e3_values = frame["e3_value"].astype(float).fillna(np.nan)
    ax.bar(
        x + width / 2,
        e3_values,
        width,
        color=REFERENCE,
        edgecolor="black",
        linewidth=0.6,
        alpha=0.65,
        label="E3 reported reference",
    )
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=18, ha="right", fontsize=8)
    ax.set_ylabel("Bits (empirical estimate)")
    ax.set_title("E4 entropy comparison with E3 (estimates, not security proofs)")
    ax.grid(axis="y", alpha=0.3)
    ax.legend(fontsize=9)
    return _save(fig, path)


def plot_multiple_record_leakage(helper_frame: pd.DataFrame, path: Path) -> Path:
    """One versus two helper records: candidate set and recovery rate."""
    conditions = ["one_record", "two_records"]
    candidate = []
    intersection = []
    rank1 = []
    recovered = []
    for condition in conditions:
        subset = helper_frame[helper_frame["condition"] == condition]
        candidate.append(float(subset["candidate_count"].mean()) if not subset.empty else np.nan)
        intersection.append(float(subset["intersection_count"].mean()) if not subset.empty else np.nan)
        rank1.append(float(subset["rank1"].mean()) if not subset.empty else np.nan)
        recovered.append(float(subset["bch_word_recovered"].mean()) if not subset.empty else np.nan)

    x = np.arange(len(conditions))
    width = 0.38
    fig, ax = plt.subplots(figsize=(8.0, 4.8))
    ax.bar(x - width / 2, candidate, width, color=HELPER, label="Coset size")
    ax.bar(x + width / 2, intersection, width, color=LINK, label="Intersection size")
    ax.set_xticks(x)
    ax.set_xticklabels(["One helper record", "Two helper records"])
    ax.set_ylabel("Template candidates")
    ax.set_title("E4 one versus two helper records")
    ax.grid(axis="y", alpha=0.3)
    ax2 = ax.twinx()
    ax2.plot(x, rank1, marker="o", color=ACCENT, label="Rank-1 rate")
    ax2.plot(x, recovered, marker="s", color=COMPROMISED, label="Codeword recovered rate")
    ax2.set_ylim(0.0, 1.05)
    ax2.set_ylabel("Rate")
    lines, labels = ax.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax.legend(lines + lines2, labels + labels2, loc="center right", fontsize=8)
    return _save(fig, path)


__all__ = [
    "plot_attacker_view_comparison",
    "plot_entropy_comparison",
    "plot_guessing_success_comparison",
    "plot_linkability_confusion_matrix",
    "plot_linkability_roc",
    "plot_multiple_record_leakage",
]
