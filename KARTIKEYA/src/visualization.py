"""Matplotlib figures for E1.

All figures are written as PNG at 200 dpi.  The functions receive already
computed data; they never fit models or select thresholds.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

import matplotlib

matplotlib.use("Agg")  # headless / reproducible figure generation

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.ticker import FuncFormatter
from scipy.stats import norm

MODEL_LABELS = {
    "mahalanobis": "Mahalanobis",
    "euclidean": "Euclidean",
    "manhattan": "Manhattan",
    "hamming_quantized": "31-bit Hamming",
}
MODEL_ORDER = ["mahalanobis", "euclidean", "manhattan", "hamming_quantized"]
MODEL_COLORS = {
    "mahalanobis": "#1f4e79",
    "euclidean": "#2e8b57",
    "manhattan": "#b8860b",
    "hamming_quantized": "#8b3a62",
}
GENUINE_COLOR = "#1f77b4"
IMPOSTOR_COLOR = "#c0392b"


def configure_style() -> None:
    plt.rcParams.update(
        {
            "figure.dpi": 120,
            "savefig.dpi": 200,
            "font.size": 10,
            "axes.titlesize": 12,
            "axes.titleweight": "bold",
            "axes.labelsize": 10,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "grid.linestyle": "--",
            "legend.fontsize": 9,
            "legend.frameon": True,
            "xtick.labelsize": 9,
            "ytick.labelsize": 9,
            "figure.autolayout": False,
        }
    )


def _save(fig: plt.Figure, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return path


def plot_roc_curves(
    roc_data: Mapping[str, Mapping[str, Any]],
    outpath: str | Path,
) -> Path:
    """Macro-average ROC curves with a per-user IQR band for the primary model."""
    configure_style()
    fig, ax = plt.subplots(figsize=(7.0, 6.0))

    for model in MODEL_ORDER:
        if model not in roc_data:
            continue
        data = roc_data[model]
        label = f"{MODEL_LABELS[model]} (AUC = {data['auc_mean']:.3f})"
        ax.plot(
            data["fpr"],
            data["tpr_mean"],
            color=MODEL_COLORS[model],
            linewidth=2.2,
            label=label,
        )
        if model == "mahalanobis":
            ax.fill_between(
                data["fpr"],
                data["tpr_q25"],
                data["tpr_q75"],
                color=MODEL_COLORS[model],
                alpha=0.12,
                linewidth=0,
                label="Mahalanobis per-user IQR",
            )
            for fpr, tpr in data.get("per_user", [])[:51]:
                ax.plot(
                    fpr,
                    tpr,
                    color=MODEL_COLORS[model],
                    alpha=0.10,
                    linewidth=0.6,
                )

    ax.plot([0, 1], [0, 1], linestyle="--", color="grey", linewidth=1.0, label="Chance")
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.0)
    ax.set_xlabel("False Acceptance Rate (FAR)")
    ax.set_ylabel("True Acceptance Rate (1 - FRR)")
    ax.set_title("E1 ROC curves — macro-average across 51 users (test sessions 5–8)")
    ax.legend(loc="lower right")
    return _save(fig, outpath)


def _probit(rate: np.ndarray | float) -> np.ndarray:
    return norm.ppf(np.clip(rate, 1e-4, 1 - 1e-4))


def plot_det_curves(
    det_data: Mapping[str, Mapping[str, Any]], outpath: str | Path
) -> Path:
    """Detection-error-tradeoff curves on probit axes."""
    configure_style()
    fig, ax = plt.subplots(figsize=(7.0, 6.0))

    for model in MODEL_ORDER:
        if model not in det_data:
            continue
        data = det_data[model]
        ax.plot(
            _probit(data["far"]),
            _probit(data["fnr_mean"]),
            color=MODEL_COLORS[model],
            linewidth=2.0,
            label=f"{MODEL_LABELS[model]} (EER = {data['eer_mean']:.3f})",
        )
        ax.scatter(
            _probit(data["eer_mean"]),
            _probit(data["eer_mean"]),
            color=MODEL_COLORS[model],
            s=26,
            zorder=5,
        )

    diagonal = np.array([1e-4, 1 - 1e-4])
    ax.plot(
        _probit(diagonal),
        _probit(diagonal),
        linestyle="--",
        color="grey",
        linewidth=1.0,
        label="FAR = FRR (EER line)",
    )

    tick_percent = np.array(
        [0.1, 0.5, 1, 2, 5, 10, 20, 40, 60, 80, 90, 95, 99, 99.9]
    )
    tick_positions = _probit(tick_percent / 100.0)
    ax.set_xticks(tick_positions)
    ax.set_yticks(tick_positions)
    formatter = FuncFormatter(lambda value, _: f"{norm.cdf(value) * 100:g}")
    ax.xaxis.set_major_formatter(formatter)
    ax.yaxis.set_major_formatter(formatter)
    ax.set_xlim(_probit(0.001), _probit(0.999))
    ax.set_ylim(_probit(0.001), _probit(0.999))
    ax.set_xlabel("False Acceptance Rate (%)")
    ax.set_ylabel("False Rejection Rate (%)")
    ax.set_title("E1 DET curves — macro-average across 51 users (test sessions 5–8)")
    ax.legend(loc="upper right")
    return _save(fig, outpath)


def plot_score_distribution(
    scores: pd.DataFrame,
    outpath: str | Path,
    *,
    model: str = "mahalanobis",
    max_quantile: float = 0.995,
) -> Path:
    """Genuine vs impostor distance distributions normalised by user threshold.

    Each user has a different distance scale and threshold, so raw distances are
    divided by that user's frozen threshold.  The vertical line at 1 is the
    acceptance boundary for every user.
    """
    configure_style()
    column = f"{model}_distance"
    threshold_column = f"{model}_threshold"
    if column not in scores or threshold_column not in scores:
        raise KeyError(f"Missing columns {column!r} / {threshold_column!r}")

    frame = scores[[column, threshold_column, "label"]].copy()
    frame["ratio"] = frame[column] / frame[threshold_column]
    finite = frame["ratio"].replace([np.inf, -np.inf], np.nan).dropna()
    upper = float(finite.quantile(max_quantile)) if len(finite) else 1.0
    upper = max(upper, 1.05)

    genuine_all = frame.loc[frame["label"] == "genuine", "ratio"]
    impostor_all = frame.loc[frame["label"] == "impostor", "ratio"]
    genuine = genuine_all[genuine_all <= upper]
    impostor = impostor_all[impostor_all <= upper]
    omitted = int((genuine_all > upper).sum() + (impostor_all > upper).sum())

    fig, ax = plt.subplots(figsize=(7.4, 5.6))
    bins = np.linspace(0.0, upper, 70)
    ax.hist(
        impostor,
        bins=bins,
        density=True,
        alpha=0.55,
        color=IMPOSTOR_COLOR,
        label=f"Impostor attempts (n={len(impostor_all):,})",
    )
    ax.hist(
        genuine,
        bins=bins,
        density=True,
        alpha=0.60,
        color=GENUINE_COLOR,
        label=f"Genuine attempts (n={len(genuine_all):,})",
    )
    ax.axvline(1.0, color="black", linestyle="--", linewidth=1.3, label="Frozen threshold")
    ax.axvspan(0.0, 1.0, color="#2e8b57", alpha=0.05)
    ax.set_xlim(0.0, upper)
    ax.set_xlabel("Mahalanobis distance divided by the user's frozen threshold")
    ax.set_ylabel("Probability density")
    ax.set_title("E1 genuine vs impostor score distribution (test sessions 5–8)")
    ax.text(
        0.99,
        0.62,
        f"[0, {upper:.2f}] shown;\n{omitted:,} values above {upper:.2f} omitted",
        transform=ax.transAxes,
        ha="right",
        va="top",
        fontsize=8,
        style="italic",
    )
    ax.legend(loc="upper right")
    return _save(fig, outpath)


def plot_far_frr_comparison(
    aggregate: pd.DataFrame, outpath: str | Path
) -> Path:
    """Grouped FAR/FRR bars at the frozen threshold for each detector."""
    configure_style()
    rows = aggregate[aggregate["metric"].isin(["far", "frr"])]
    if rows.empty:
        raise ValueError("Aggregate table has no far/frr rows")
    pivot = rows.pivot(index="model", columns="metric", values="mean")
    pivot = pivot.reindex([m for m in MODEL_ORDER if m in pivot.index])

    labels = [MODEL_LABELS.get(m, m) for m in pivot.index]
    x = np.arange(len(labels))
    width = 0.36

    fig, ax = plt.subplots(figsize=(8.0, 5.2))
    far = pivot["far"].to_numpy()
    frr = pivot["frr"].to_numpy()
    ax.bar(x - width / 2, far, width, color="#c0392b", label="FAR (impostors accepted)")
    ax.bar(x + width / 2, frr, width, color="#1f77b4", label="FRR (genuine rejected)")

    for offset, values in ((-width / 2, far), (width / 2, frr)):
        for xi, value in zip(x + offset, values):
            ax.text(
                xi,
                value,
                f"{value:.3f}",
                ha="center",
                va="bottom",
                fontsize=7.5,
                rotation=0,
            )

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Error rate")
    ax.set_ylim(0.0, max(float(np.nanmax(np.concatenate([far, frr]))) * 1.25, 0.05))
    ax.set_title("E1 FAR and FRR at the frozen validation threshold (test sessions 5–8)")
    ax.legend(loc="upper right")
    return _save(fig, outpath)


def plot_per_user_eer(
    user_metrics: pd.DataFrame, outpath: str | Path
) -> Path:
    """Per-user EER, sorted by the primary Mahalanobis model."""
    configure_style()
    primary = user_metrics[user_metrics["model"] == "mahalanobis"].copy()
    if primary.empty:
        raise ValueError("No Mahalanobis user rows")
    primary = primary.sort_values("eer", kind="mergesort").reset_index(drop=True)
    order = primary["user_id_pseudonym"].tolist()
    rank = np.arange(1, len(order) + 1)

    quant = (
        user_metrics[user_metrics["model"] == "hamming_quantized"]
        .set_index("user_id_pseudonym")
        .reindex(order)
    )

    fig, ax = plt.subplots(figsize=(14.0, 5.4))
    ax.bar(
        rank,
        primary["eer"].to_numpy(),
        color=MODEL_COLORS["mahalanobis"],
        alpha=0.85,
        label="Mahalanobis",
        width=0.8,
    )
    ax.scatter(
        rank,
        quant["eer"].to_numpy(),
        marker="D",
        s=20,
        color=MODEL_COLORS["hamming_quantized"],
        label="31-bit Hamming",
        zorder=5,
    )
    median_eer = float(np.nanmedian(primary["eer"]))
    ax.axhline(
        median_eer,
        color="black",
        linestyle="--",
        linewidth=1.0,
        label=f"Mahalanobis median EER = {median_eer:.3f}",
    )
    ax.set_xlim(0.5, len(order) + 0.5)
    ax.set_xlabel("Enrolled users (pseudonymous), sorted by Mahalanobis EER")
    ax.set_ylabel("Equal Error Rate (EER)")
    ax.set_title("E1 per-user EER — Mahalanobis vs 31-bit quantized Hamming")
    ax.legend(loc="upper left", ncol=3)
    return _save(fig, outpath)


def plot_hamming_distribution(
    scores: pd.DataFrame, outpath: str | Path
) -> Path:
    """Discrete Hamming-distance distribution for the 31-bit representation."""
    configure_style()
    frame = scores[["hamming_quantized_distance", "label"]].copy()
    max_bits = int(frame["hamming_quantized_distance"].max())
    values = np.arange(0, max_bits + 1)

    proportions = {}
    for label in ("genuine", "impostor"):
        subset = frame.loc[frame["label"] == label, "hamming_quantized_distance"]
        counts = subset.value_counts().reindex(values, fill_value=0).to_numpy()
        proportions[label] = counts / counts.sum() if counts.sum() else counts

    fig, ax = plt.subplots(figsize=(8.2, 5.4))
    width = 0.4
    ax.bar(
        values - width / 2,
        proportions["impostor"],
        width,
        color=IMPOSTOR_COLOR,
        alpha=0.8,
        label=f"Impostor attempts (n={int((frame['label'] == 'impostor').sum()):,})",
    )
    ax.bar(
        values + width / 2,
        proportions["genuine"],
        width,
        color=GENUINE_COLOR,
        alpha=0.85,
        label=f"Genuine attempts (n={int((frame['label'] == 'genuine').sum()):,})",
    )
    ax.set_xticks(values)
    ax.set_xlabel("Hamming distance from the enrolled 31-bit template")
    ax.set_ylabel("Proportion of attempts within class")
    ax.set_title(
        "E1 Hamming-distance distribution for the 31-bit quantized representation\n"
        "(frozen median/≥/majority rule: all-ones template for every user)"
    )
    ax.legend(loc="upper right")
    return _save(fig, outpath)
