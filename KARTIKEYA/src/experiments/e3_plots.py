"""Figures for QPriv-ZTA E3 (entropy estimation).

Every panel visualises values measured by the E3 pipeline.  No estimator is
fitted and no synthetic value is drawn here.  PNGs are written headless at
200 dpi, matching the E1/E2 figure style.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ACCENT = "#1f4e79"
BASELINE = "#1f77b4"
SENSITIVITY = "#c0392b"
TEMPLATE = "#2e7d32"
RANDOM = "#6c757d"
BUDGETS = (10, 100, 1000, 10000)

SCENARIO_COLORS = {
    "S0_aux_only": "#1f77b4",
    "S1_public_quantizer": "#d97706",
    "S2_task_metadata": "#2e7d32",
    "S3_target_template": "#c0392b",
    "R_random": "#6c757d",
}
SCENARIO_LABELS = {
    "S0_aux_only": "S0 auxiliary only (baseline)",
    "S1_public_quantizer": "S1 public quantizer",
    "S2_task_metadata": "S2 feature schema",
    "S3_target_template": "S3 exposed template",
    "R_random": "Uniform random",
}


def _style() -> None:
    plt.rcParams.update(
        {
            "figure.dpi": 200,
            "savefig.dpi": 200,
            "font.size": 9,
            "axes.titlesize": 11,
            "axes.labelsize": 9.5,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "grid.linewidth": 0.6,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "legend.frameon": False,
            "legend.fontsize": 8,
        }
    )


def _save(fig: plt.Figure, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return path


def plot_per_bit_entropy(per_bit: pd.DataFrame, path: Path) -> Path:
    """Pooled and mean per-user marginal min-entropy for each bit."""
    _style()
    test = per_bit[per_bit["split"] == "test"].sort_values("bit_index")
    x = test["bit_index"].to_numpy(int)
    mean = test["mean_user_min_entropy_bits"].to_numpy(float)
    low = test["min_entropy_user_ci_low"].to_numpy(float)
    high = test["min_entropy_user_ci_high"].to_numpy(float)
    pooled = test["pooled_min_entropy_bits"].to_numpy(float)

    fig, ax = plt.subplots(figsize=(10.0, 3.8))
    ax.bar(x, pooled, color="#9ecae1", edgecolor="#4a7fa5", linewidth=0.5,
           label="Pooled attempts")
    ax.errorbar(
        x,
        mean,
        yerr=[np.clip(mean - low, 0, None), np.clip(high - mean, 0, None)],
        fmt="o",
        markersize=3.2,
        color=ACCENT,
        ecolor=ACCENT,
        elinewidth=0.9,
        capsize=1.8,
        label="Mean user (95% user-bootstrap CI)",
    )
    ax.set_xlabel("Bit index (feature)")
    ax.set_ylabel("Marginal min-entropy (bits)")
    ax.set_ylim(0, 1.05)
    ax.set_xticks(x)
    short = [name.split(".")[0] for name in test["feature"]]
    ax.set_xticklabels(short, rotation=90, fontsize=7)
    ax.set_title("E3: per-bit marginal min-entropy on held-out test attempts (frozen E1 quantizer)")
    ax.legend(loc="upper right", ncol=2)
    return _save(fig, path)


def plot_joint_entropy_distribution(
    user_entropy: pd.DataFrame,
    joint_entropy: pd.DataFrame,
    path: Path,
) -> Path:
    """Distribution of per-user joint-word estimates against sample ceilings."""
    _style()
    test = user_entropy[user_entropy["split"] == "test"]
    pooled_row = joint_entropy[
        (joint_entropy["population"] == "pooled_attempts")
        & (joint_entropy["split"] == "test")
    ].iloc[0]
    n_attempts = int(test["n_attempts"].iloc[0])

    fig, ax = plt.subplots(figsize=(7.6, 4.2))
    bins = np.linspace(0, 31, 32)
    ax.hist(
        test["joint_plugin_shannon_bits"],
        bins=bins,
        alpha=0.55,
        color=BASELINE,
        label="Plug-in Shannon (per user)",
        edgecolor="white",
    )
    ax.hist(
        test["joint_miller_madow_bits"],
        bins=bins,
        alpha=0.45,
        color=SENSITIVITY,
        label="Miller-Madow (per user)",
        edgecolor="white",
    )
    ax.hist(
        test["joint_chao_shen_bits"],
        bins=bins,
        alpha=0.45,
        color=TEMPLATE,
        label="Chao-Shen (per user)",
        edgecolor="white",
    )
    ax.axvline(
        float(pooled_row["plugin_shannon_bits"]),
        color="black",
        linestyle="--",
        linewidth=1.2,
        label=f"Pooled plug-in = {float(pooled_row['plugin_shannon_bits']):.2f} bits",
    )
    ax.axvline(
        np.log2(n_attempts),
        color=RANDOM,
        linestyle=":",
        linewidth=1.4,
        label=f"Sample ceiling log2({n_attempts}) = {np.log2(n_attempts):.2f} bits",
    )
    ax.axvline(
        31,
        color="#444444",
        linestyle="-.",
        linewidth=1.0,
        label="log2 word alphabet = 31 bits",
    )
    ax.set_xlabel("Estimated joint entropy (bits)")
    ax.set_ylabel("Users")
    ax.set_title("E3: joint 31-bit word entropy is sample-limited")
    ax.legend(loc="upper left", fontsize=7.4)
    return _save(fig, path)


def plot_bit_correlation(bit_frame: pd.DataFrame, path: Path) -> Path:
    """Mean within-user Pearson correlation between bit positions."""
    _style()
    subset = bit_frame[bit_frame["population"] == "fisher_mean_users"]
    size = int(subset["bit_i"].max()) + 1
    matrix = np.full((size, size), np.nan)
    for _, row in subset.iterrows():
        matrix[int(row["bit_i"]), int(row["bit_j"])] = float(row["pearson_correlation"])
        matrix[int(row["bit_j"]), int(row["bit_i"])] = float(row["pearson_correlation"])

    fig, ax = plt.subplots(figsize=(6.6, 5.6))
    image = ax.imshow(matrix, cmap="RdBu_r", vmin=-1, vmax=1, interpolation="nearest")
    ax.set_xlabel("Bit index")
    ax.set_ylabel("Bit index")
    ax.set_title("E3: mean within-user bit correlation (test attempts)")
    ax.grid(False)
    colorbar = fig.colorbar(image, ax=ax, fraction=0.046, pad=0.03)
    colorbar.set_label("Pearson r (Fisher-averaged over users)")
    return _save(fig, path)


def plot_session_stability(session_summary: pd.DataFrame, path: Path) -> Path:
    """Template agreement and Hamming distance by session."""
    _style()
    fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.8))
    colors = {"enrolment": "#1f77b4", "validation": "#d97706", "test": "#2e7d32"}
    for split, group in session_summary.groupby("split", sort=False):
        group = group.copy()
        sessions = sorted(group["session_id"].unique())
        agreement = []
        agreement_low = []
        agreement_high = []
        hamming = []
        hamming_low = []
        hamming_high = []
        for session in sessions:
            block = group[group["session_id"] == session].set_index("metric")
            agreement.append(float(block.loc["mean_template_agreement", "mean"]))
            agreement_low.append(float(block.loc["mean_template_agreement", "ci_low"]))
            agreement_high.append(float(block.loc["mean_template_agreement", "ci_high"]))
            hamming.append(float(block.loc["mean_hamming_to_template", "mean"]))
            hamming_low.append(float(block.loc["mean_hamming_to_template", "ci_low"]))
            hamming_high.append(float(block.loc["mean_hamming_to_template", "ci_high"]))
        agreement = np.asarray(agreement)
        hamming = np.asarray(hamming)
        axes[0].errorbar(
            sessions,
            agreement,
            yerr=[
                np.clip(agreement - np.asarray(agreement_low), 0, None),
                np.clip(np.asarray(agreement_high) - agreement, 0, None),
            ],
            marker="o",
            markersize=4,
            linewidth=1.3,
            capsize=2.5,
            color=colors.get(split, RANDOM),
            label=split,
        )
        axes[1].errorbar(
            sessions,
            hamming,
            yerr=[
                np.clip(hamming - np.asarray(hamming_low), 0, None),
                np.clip(np.asarray(hamming_high) - hamming, 0, None),
            ],
            marker="o",
            markersize=4,
            linewidth=1.3,
            capsize=2.5,
            color=colors.get(split, RANDOM),
            label=split,
        )
    axes[0].axhline(0.5, color=RANDOM, linestyle=":", linewidth=1.0, label="chance 0.5")
    axes[0].set_xlabel("Session")
    axes[0].set_ylabel("Mean per-bit agreement with template")
    axes[0].set_ylim(0, 1.02)
    axes[0].set_title("Bit agreement with enrolled template")
    axes[0].legend(fontsize=7.5)
    axes[1].axhline(15.5, color=RANDOM, linestyle=":", linewidth=1.0, label="chance 15.5")
    axes[1].set_xlabel("Session")
    axes[1].set_ylabel("Mean Hamming distance")
    axes[1].set_title("Distance from enrolled template")
    axes[1].legend(fontsize=7.5)
    fig.suptitle("E3: session stability of the frozen representation", fontsize=11)
    return _save(fig, path)


def _success_curve(
    ax: plt.Axes,
    summary: pd.DataFrame,
    target_kind: str,
    *,
    show_random: bool = True,
) -> None:
    block = summary[
        (summary["population"] == "per_user_mean")
        & (summary["target_kind"] == target_kind)
    ]
    for scenario, group in block.groupby("scenario", sort=False):
        if scenario == "R_random" and not show_random:
            continue
        group = group.sort_values("budget")
        x = group["budget"].to_numpy(float)
        y = group["mean_user_success_rate"].to_numpy(float)
        low = group["ci_low"].to_numpy(float)
        high = group["ci_high"].to_numpy(float)
        ax.errorbar(
            x,
            y * 100.0,
            yerr=[
                np.clip(y - low, 0, None) * 100.0,
                np.clip(high - y, 0, None) * 100.0,
            ],
            marker="o",
            markersize=4,
            linewidth=1.3,
            capsize=2.5,
            color=SCENARIO_COLORS.get(scenario, RANDOM),
            label=SCENARIO_LABELS.get(scenario, scenario),
        )
    ax.set_xscale("log")
    ax.set_xticks(BUDGETS)
    ax.set_xticklabels([str(value) for value in BUDGETS])
    ax.set_xlabel("Guessing budget (candidates)")
    ax.set_ylabel("Mean user exact-match rate (%)")
    ax.set_ylim(bottom=0)


def plot_guessing_success(guessing: pd.DataFrame, path: Path) -> Path:
    """Budgeted exact-word guessing for attempt and template targets."""
    _style()
    fig, axes = plt.subplots(1, 2, figsize=(10.2, 4.0), sharey=False)
    _success_curve(axes[0], guessing, "attempt")
    axes[0].set_title("Fresh test attempts")
    axes[0].legend(fontsize=7, loc="upper left")
    _success_curve(axes[1], guessing, "template")
    axes[1].set_title("Enrolled templates")
    # The template panel has no data between the near-zero curves and the
    # degenerate 100% curves; centre-right keeps the legend clear of both.
    axes[1].legend(fontsize=7, loc="center right")
    fig.suptitle(
        "E3: exact 31-bit word recovery under documented side-information scenarios",
        fontsize=11,
    )
    return _save(fig, path)


def _ecdf(values: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    values = np.sort(np.asarray(values, dtype=float))
    if values.size == 0:
        return values, values
    y = np.arange(1, values.size + 1) / values.size
    return values, y


def plot_side_information(guessing: pd.DataFrame, path: Path) -> Path:
    """Compare side-information scenarios and show per-user variation."""
    _style()
    block = guessing[
        (guessing["population"] == "per_user_mean")
        & (guessing["target_kind"] == "attempt")
    ]
    scenarios = [name for name in SCENARIO_COLORS if name in set(block["scenario"])]
    fig, axes = plt.subplots(1, 2, figsize=(10.4, 4.0))

    width = 0.8 / max(len(scenarios), 1)
    positions = np.arange(len(BUDGETS))
    for index, scenario in enumerate(scenarios):
        group = block[block["scenario"] == scenario].set_index("budget")
        values = []
        lows = []
        highs = []
        for budget in BUDGETS:
            if budget not in group.index:
                values.append(np.nan)
                lows.append(np.nan)
                highs.append(np.nan)
                continue
            row = group.loc[budget]
            values.append(float(row["mean_user_success_rate"]) * 100.0)
            lows.append(float(row["ci_low"]) * 100.0)
            highs.append(float(row["ci_high"]) * 100.0)
        values = np.asarray(values)
        axes[0].bar(
            positions + (index - (len(scenarios) - 1) / 2) * width,
            values,
            width=width,
            color=SCENARIO_COLORS.get(scenario, RANDOM),
            label=SCENARIO_LABELS.get(scenario, scenario),
        )
    axes[0].set_xticks(positions)
    axes[0].set_xticklabels([str(value) for value in BUDGETS])
    axes[0].set_xlabel("Guessing budget")
    axes[0].set_ylabel("Mean user exact-match rate (%)")
    axes[0].set_title("Side-information scenarios (attempts)")
    axes[0].legend(fontsize=7, loc="upper left")

    per_user = guessing[
        (guessing["population"] == "user")
        & (guessing["target_kind"] == "attempt")
        & (guessing["success_rate_at_1000"].notna())
    ]
    for scenario in scenarios:
        group = per_user[per_user["scenario"] == scenario]
        if group.empty:
            continue
        x, y = _ecdf(group["success_rate_at_1000"].to_numpy(float) * 100.0)
        axes[1].step(
            x,
            y,
            where="post",
            color=SCENARIO_COLORS.get(scenario, RANDOM),
            linewidth=1.4,
            label=SCENARIO_LABELS.get(scenario, scenario),
        )
    axes[1].set_xlabel("Per-user exact-match rate at budget 1,000 (%)")
    axes[1].set_ylabel("Cumulative fraction of users")
    axes[1].set_ylim(0, 1.02)
    axes[1].set_title("Per-user variation at budget 1,000")
    axes[1].legend(fontsize=7, loc="lower right")
    fig.suptitle("E3: side information changes guessing only modestly", fontsize=11)
    return _save(fig, path)
