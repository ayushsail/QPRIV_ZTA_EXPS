"""Figures and Markdown report for QPriv-ZTA E2.

Figures are written headless as PNG at 200 dpi.  They only visualise values
that the experiment already measured; no model is fitted here.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

GENUINE_COLOR = "#1f77b4"
IMPOSTOR_COLOR = "#c0392b"
ACCENT_COLOR = "#1f4e79"
THRESHOLD_COLOR = "#6c757d"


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
            "legend.fontsize": 8.5,
        }
    )


def _save(fig: plt.Figure, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return path


def plot_hamming_distances(raw: pd.DataFrame, path: Path) -> Path:
    """Genuine vs impostor Hamming distance on the frozen test split."""
    _style()
    test = raw[raw["split"] == "test"]
    genuine = test.loc[test["label"] == "genuine", "hamming_distance"].to_numpy(float)
    impostor = test.loc[test["label"] == "impostor", "hamming_distance"].to_numpy(float)

    fig, axes = plt.subplots(1, 2, figsize=(9.2, 3.5))
    bins = np.arange(-0.5, 32.5, 1.0)
    axes[0].hist(genuine, bins=bins, density=True, alpha=0.65,
                 color=GENUINE_COLOR, label=f"Genuine (n={genuine.size:,})")
    axes[0].hist(impostor, bins=bins, density=True, alpha=0.55,
                 color=IMPOSTOR_COLOR, label=f"Impostor (n={impostor.size:,})")
    axes[0].axvline(np.mean(genuine), color=GENUINE_COLOR, ls="--", lw=1.2,
                    label=f"Genuine mean {np.mean(genuine):.2f}")
    axes[0].axvline(np.mean(impostor), color=IMPOSTOR_COLOR, ls="--", lw=1.2,
                    label=f"Impostor mean {np.mean(impostor):.2f}")
    axes[0].set_xlabel("Hamming distance to enrolled template (bits)")
    axes[0].set_ylabel("Density")
    axes[0].set_title("31-bit Hamming distance, frozen test")
    axes[0].set_xlim(-0.5, 31.5)
    axes[0].legend(loc="upper left")

    users = sorted(test["user_id_pseudonym"].unique())
    gen_means = test[test["label"] == "genuine"].groupby("user_id_pseudonym")[
        "hamming_distance"
    ].mean().reindex(users)
    imp_means = test[test["label"] == "impostor"].groupby("user_id_pseudonym")[
        "hamming_distance"
    ].mean().reindex(users)
    axes[1].scatter(gen_means, imp_means, s=18, color=ACCENT_COLOR, alpha=0.8)
    lim = [0, 31]
    axes[1].plot(lim, lim, color=THRESHOLD_COLOR, ls=":", lw=1)
    axes[1].set_xlim(lim)
    axes[1].set_ylim(lim)
    axes[1].set_xlabel("Per-user genuine mean Hamming")
    axes[1].set_ylabel("Per-user impostor mean Hamming")
    axes[1].set_title("Per-user means (points above the line are separable)")
    return _save(fig, path)


def plot_genuine_success(comparison: pd.DataFrame, path: Path) -> Path:
    """Validation and frozen-test genuine reconstruction success by code."""
    _style()
    primary = comparison[comparison["quantizer"] == "median_ge_tie1"].copy()
    primary = primary.sort_values("k", ascending=False)
    labels = [
        f"[31,{int(k)}] t={int(t)}"
        for k, t in zip(primary["k"], primary["t"])
    ]
    x = np.arange(len(primary))
    fig, ax = plt.subplots(figsize=(9.2, 3.8))
    ax.bar(x - 0.19, primary["genuine_success_rate"], width=0.38,
           color=ACCENT_COLOR, label="Validation (session 4)")
    ax.bar(x + 0.19, primary["test_genuine_success_rate"], width=0.38,
           color=GENUINE_COLOR, label="Test (frozen config only)")
    ax.axhline(0.80, color=THRESHOLD_COLOR, ls="--", lw=1.1,
               label="Pre-registered genuine threshold (0.80)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=20, ha="right")
    ax.set_ylim(0, 1.0)
    ax.set_ylabel("Genuine reconstruction rate")
    ax.set_title("Genuine exact-codeword reconstruction by BCH configuration")
    ax.legend(loc="upper left")
    return _save(fig, path)


def plot_impostor_rate(comparison: pd.DataFrame, path: Path) -> Path:
    """Validation and frozen-test impostor reconstruction rate by code."""
    _style()
    primary = comparison[comparison["quantizer"] == "median_ge_tie1"].copy()
    primary = primary.sort_values("k", ascending=False)
    labels = [
        f"[31,{int(k)}] t={int(t)}"
        for k, t in zip(primary["k"], primary["t"])
    ]
    x = np.arange(len(primary))
    fig, ax = plt.subplots(figsize=(9.2, 3.8))
    ax.bar(x - 0.19, primary["impostor_rate"], width=0.38,
           color="#8b3a62", label="Validation (session 4)")
    ax.bar(x + 0.19, primary["test_impostor_rate"], width=0.38,
           color=IMPOSTOR_COLOR, label="Test (frozen config only)")
    ax.axhline(0.01, color=THRESHOLD_COLOR, ls="--", lw=1.1,
               label="Pre-registered impostor ceiling (0.01)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=20, ha="right")
    ax.set_ylim(0, max(0.05, float(np.nanmax(
        primary[["impostor_rate", "test_impostor_rate"]].to_numpy(float)
    )) * 1.15))
    ax.set_ylabel("Impostor exact reconstruction rate")
    ax.set_title("Impostor reconstruction by BCH configuration")
    ax.legend(loc="upper left")
    return _save(fig, path)


def plot_parameter_comparison(comparison: pd.DataFrame, path: Path) -> Path:
    """Genuine-vs-impostor trade-off on validation for every configuration."""
    _style()
    primary = comparison[comparison["quantizer"] == "median_ge_tie1"].copy()
    primary = primary.sort_values("k", ascending=False)
    fig, ax = plt.subplots(figsize=(7.2, 4.8))
    colors = plt.cm.viridis(np.linspace(0.15, 0.85, len(primary)))
    for color, (_, row) in zip(colors, primary.iterrows()):
        ax.scatter(
            row["impostor_rate"],
            row["genuine_success_rate"],
            s=58,
            color=color,
            edgecolor="white",
            linewidth=0.6,
            zorder=3,
            label=f"k={int(row['k'])}, t={int(row['t'])}",
        )
    ax.axvline(0.01, color=THRESHOLD_COLOR, ls="--", lw=1.1,
               label="Impostor ceiling 0.01")
    ax.axhline(0.80, color=THRESHOLD_COLOR, ls=":", lw=1.1,
               label="Genuine threshold 0.80")
    ax.set_xlabel("Validation impostor reconstruction rate")
    ax.set_ylabel("Validation genuine reconstruction rate")
    ax.set_title("Validation trade-off (no point enters the defensible corner)")
    ax.set_xlim(left=0)
    ax.set_ylim(0, 1.0)
    ax.legend(loc="upper right", fontsize=8)
    return _save(fig, path)


def plot_latency(raw: pd.DataFrame, path: Path) -> Path:
    """Distribution of measured per-attempt decode latency."""
    _style()
    values = raw.loc[raw["latency_ms"].notna(), "latency_ms"].to_numpy(float)
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    if values.size:
        ax.hist(values, bins=min(50, max(10, values.size // 10)),
                color=ACCENT_COLOR, alpha=0.8)
        ax.axvline(np.median(values), color=GENUINE_COLOR, ls="--", lw=1.2,
                   label=f"Median {np.median(values):.4f} ms")
        ax.axvline(np.percentile(values, 95), color=IMPOSTOR_COLOR, ls=":", lw=1.2,
                   label=f"P95 {np.percentile(values, 95):.4f} ms")
        ax.legend(loc="upper right")
    ax.set_xlabel("Per-attempt decode latency (ms)")
    ax.set_ylabel("Attempts")
    ax.set_title("Code-offset decode latency (deterministic sample)")
    return _save(fig, path)


# --------------------------------------------------------------------------- #
# Markdown report
# --------------------------------------------------------------------------- #
def _fmt(value: Any, digits: int = 4) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "unavailable"
    if not np.isfinite(number):
        return "unavailable"
    return f"{number:.{digits}f}"


def _pct(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "unavailable"
    if not np.isfinite(number):
        return "unavailable"
    return f"{100.0 * number:.2f}%"


def write_report(
    summary: Mapping[str, Any],
    validation_primary: pd.DataFrame,
    diagnostic: pd.DataFrame,
    test_summary: Mapping[str, Any],
    path: Path,
) -> Path:
    """Write the required E2 Markdown report from measured values."""
    selection = summary["selection"]
    test = summary["test"]
    latency = test["latency"]
    pooled = test["pooled"]
    run = summary["run"]
    integrity = summary["integrity"]
    configs = summary["bch"]["configurations"]

    lines: list[str] = []
    lines.append("# QPriv-ZTA — Experiment E2: Fuzzy Reconstruction")
    lines.append("")
    lines.append(f"- **Run ID:** `{run['run_id']}`")
    lines.append(f"- **Started (UTC):** {run['started_utc']}")
    lines.append(f"- **Finished (UTC):** {run['finished_utc']}")
    lines.append(f"- **Git commit:** `{run['git_commit']}`")
    lines.append("- **Code state:** the commit above is the base repository revision; "
                 "the E2 modules, configuration and tests were uncommitted when this "
                 "run was executed. The full source tree is retained in the workspace "
                 "and the rerun command at the end of this report reproduces the run.")
    lines.append(f"- **Seed:** {run['seed']}")
    lines.append("- **Scope:** fuzzy reconstruction only. This experiment does not "
                 "validate the full QPriv-ZTA framework, ZKP, ML-KEM or ML-DSA.")
    lines.append("")

    lines.append("## 1. Implementation")
    lines.append("")
    lines.append("The frozen E1 behavioural representation is reused without "
                 "modification: per-feature enrolment median, bit = 1 when "
                 "`value >= threshold`, and a bitwise-majority template with an "
                 "exact tie mapped to 1. Code-offset helper data is `P = w XOR c`. "
                 "A fresh attempt is decoded from `w' XOR P`; success requires the "
                 "decoder output to equal the enrolled codeword `c` exactly.")
    lines.append("")
    lines.append("Enrolment uses sessions 1-3 only. Validation is session 4. Test "
                 "is sessions 5-8 and is scored once, after the configuration is "
                 "frozen on validation. `subject`, `sessionIndex` and `rep` are "
                 "metadata only and are never biometric features.")
    lines.append("")

    lines.append("## 2. BCH configurations")
    lines.append("")
    lines.append("| Config | n | k | d | t | Generator polynomial |")
    lines.append("|---|---:|---:|---:|---:|---|")
    for name, meta in configs.items():
        lines.append(
            f"| `{name}` | {meta['n']} | {meta['k']} | {meta['d']} | "
            f"{meta['t']} | `{meta['generator_polynomial']}` |"
        )
    lines.append("")
    lines.append("Codes were constructed with `galois` "
                 f"{summary['bch']['library_version']}. `n = 31` is supported "
                 "natively as primitive binary BCH over GF(2^5); there is no "
                 "padding, truncation or bit remapping. The sweep covers the "
                 "supported values `t = 1, 2, 3, 5, 7, 15`; there is no distinct "
                 "`t = 4` code for `n = 31`, and the `k = 11` code is the "
                 "`t = 5` code. Full generator and parity-check matrices are "
                 "recorded in `results/E2_summary.json` under "
                 "`bch.configurations`. Decoding uses an in-repo syndrome-table "
                 "bounded-distance decoder, cross-checked against `galois` in the "
                 "test suite. Success is never inferred from the decoder status; "
                 "it requires an exact codeword match.")
    lines.append("")

    lines.append("## 3. Validation sweep (selection data only)")
    lines.append("")
    lines.append("| Config | Genuine rate | Impostor rate | Youden J | "
                 "Gen. Hamming | Imp. Hamming |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    for _, row in validation_primary.sort_values("k", ascending=False).iterrows():
        lines.append(
            f"| `{row['bch_config']}` | {_pct(row['genuine_success_rate'])} | "
            f"{_pct(row['impostor_rate'])} | {_fmt(row['youden_j'])} | "
            f"{_fmt(row['hamming_genuine_mean'], 2)} | "
            f"{_fmt(row['hamming_impostor_mean'], 2)} |"
        )
    lines.append("")
    lines.append("Validation selection rule (pre-registered before scoring test): "
                 f"genuine success >= {_pct(selection['rule']['min_genuine_success'])} "
                 f"and impostor rate <= {_pct(selection['rule']['max_impostor_rate'])}. "
                 "If no configuration qualifies, the experiment reports that no "
                 "defensible configuration exists and freezes the most informative "
                 "fallback (highest genuine rate, then highest Youden J, then lowest "
                 "impostor rate, then largest k) for a descriptive test run only.")
    lines.append("")

    lines.append("## 4. Selected configuration and frozen test result")
    lines.append("")
    lines.append(f"- **Selected:** `{selection['selected_bch']}` "
                 f"`[n={selection['selected_n']}, k={selection['selected_k']}, "
                 f"d={selection['selected_d']}, t={selection['selected_t']}]`")
    lines.append(f"- **Defensible:** {'YES' if selection['defensible'] else 'NO'}")
    lines.append(f"- **Rationale:** {selection['reason']}")
    lines.append(f"- **Genuine reconstruction (macro over users):** "
                 f"{_pct(test['genuine_success_rate_macro'])}")
    lines.append(f"- **Impostor reconstruction (macro over users):** "
                 f"{_pct(test['impostor_rate_macro'])}")
    lines.append(f"- **Youden J (macro):** {_fmt(test['youden_j_macro'])}")
    lines.append(f"- **Pooled genuine:** {pooled['genuine_successes']:,} / "
                 f"{pooled['genuine_attempts']:,} ({_pct(pooled['genuine_success_rate'])})")
    lines.append(f"- **Pooled impostor:** {pooled['impostor_successes']:,} / "
                 f"{pooled['impostor_attempts']:,} ({_pct(pooled['impostor_rate'])})")
    lines.append(f"- **Decoder failures (genuine / impostor):** "
                 f"{pooled['decoder_failures_genuine']:,} / "
                 f"{pooled['decoder_failures_impostor']:,}")
    lines.append(f"- **Miscorrections (genuine / impostor):** "
                 f"{pooled['miscorrections_genuine']:,} / "
                 f"{pooled['miscorrections_impostor']:,}")
    lines.append("")
    lines.append("**Measured:** the frozen-test rates, Hamming statistics, "
                 "decoder outcomes and latency above. **Unavailable by design:** "
                 "test metrics for the five unselected BCH configurations and for "
                 "the diagnostic quantizer; those were evaluated on validation "
                 "only to keep the test score a single frozen evaluation.")
    lines.append("")

    lines.append("## 5. Hamming distances")
    lines.append("")
    lines.append("| Population | Mean | Median | SD |")
    lines.append("|---|---:|---:|---:|")
    lines.append(
        f"| Genuine (test) | {_fmt(pooled['hamming_genuine_mean'], 3)} | "
        f"{_fmt(pooled['hamming_genuine_median'], 3)} | "
        f"{_fmt(pooled['hamming_genuine_std'], 3)} |"
    )
    lines.append(
        f"| Impostor (test) | {_fmt(pooled['hamming_impostor_mean'], 3)} | "
        f"{_fmt(pooled['hamming_impostor_median'], 3)} | "
        f"{_fmt(pooled['hamming_impostor_std'], 3)} |"
    )
    lines.append("")

    lines.append("## 6. Latency")
    lines.append("")
    lines.append("Measured per-attempt XOR + bounded-distance decode + exact "
                 f"comparison on {latency['n_samples']:,} deterministic samples, "
                 f"after {latency['warmup_attempts']} warm-up decodes.")
    lines.append(f"- **Median:** {_fmt(latency['median_ms'], 4)} ms")
    lines.append(f"- **P95:** {_fmt(latency['p95_ms'], 4)} ms")
    lines.append(f"- **Mean:** {_fmt(latency['mean_ms'], 4)} ms")
    lines.append("")

    lines.append("## 7. Diagnostic quantizer (validation only)")
    lines.append("")
    lines.append("A pre-registered strict comparison (`value > threshold`, "
                 "majority tie -> 0) was evaluated on validation only to isolate "
                 "the effect of the E1 equality/tie rule. It was **not** scored on "
                 "test, so the formal test result remains a single frozen evaluation.")
    lines.append("")
    if not diagnostic.empty:
        diag_mean = diagnostic.groupby("bch_config", observed=True)[
            ["genuine_success_rate", "impostor_rate"]
        ].mean()
        lines.append("| Config | Genuine rate | Impostor rate |")
        lines.append("|---|---:|---:|")
        for name, row in diag_mean.iterrows():
            lines.append(
                f"| `{name}` | {_pct(row['genuine_success_rate'])} | "
                f"{_pct(row['impostor_rate'])} |"
            )
    lines.append("")

    lines.append("## 8. Negative finding and interpretation")
    lines.append("")
    lines.append("The frozen E1 quantizer produces a **constant template** for "
                 "every user: all 31 bits are 1 under the primary rule, and all 31 "
                 "bits are 0 under the strict diagnostic. A constant template is "
                 "not a user-specific biometric representation. Because `w` is "
                 "constant, `P = w XOR c` reveals `c` up to a fixed public mask. "
                 "On the frozen test split the genuine mean Hamming distance is "
                 f"{_fmt(pooled['hamming_genuine_mean'], 2)} bits and the impostor "
                 f"mean is {_fmt(pooled['hamming_impostor_mean'], 2)} bits. The "
                 "genuine mean is farther from the all-ones template than the "
                 "impostor mean, so there is no usable user-specific signal: the "
                 "measured test Youden J is "
                 f"{_fmt(test['youden_j_macro'])} (negative).")
    lines.append("")
    lines.append("Consequently the measured reconstruction rates must not be "
                 "presented as secret recovery or as evidence that fuzzy "
                 "extraction works. The defensible conclusion is that this "
                 "representation is unsuitable for code-offset fuzzy "
                 "reconstruction as frozen in E1.")
    lines.append("")

    lines.append("## 9. Integrity checks")
    lines.append("")
    lines.append(f"- E1 output files unchanged: **{integrity['e1_outputs']['unchanged']}** "
                 f"({integrity['e1_outputs']['checked_files']} files checked)")
    lines.append(f"- Dataset SHA-256 unchanged: **{integrity['dataset_sha256_unchanged']}**")
    lines.append(f"- Exported columns contain no secret/helper/codeword fields: "
                 f"**{integrity['raw_columns_no_secrets']['passed']}**")
    lines.append(f"- Expected attempt counts: **{integrity['raw_counts']['passed']}**")
    lines.append(f"- Pseudonymous identifiers only: **{integrity['pseudonymous_ids_only']}**")
    n_resamples = summary.get("config", {}).get("evaluation", {}).get(
        "bootstrap_resamples", "configured"
    )
    lines.append("- User-level percentile bootstrap confidence intervals "
                 f"({n_resamples} resamples) are written to "
                 "`results/processed/E2_aggregate_metrics.csv`.")
    lines.append("")

    lines.append("## 10. Output paths")
    lines.append("")
    for label, value in summary["outputs"].items():
        if isinstance(value, dict):
            for name, sub in value.items():
                lines.append(f"- {label}/{name}: `{sub}`")
        else:
            lines.append(f"- {label}: `{value}`")
    lines.append(f"- Log: `{run['log_path']}`")
    lines.append("")

    lines.append("## 11. Limitations and rerun command")
    lines.append("")
    lines.append("- The CMU dataset is fixed-password typing, not continuous "
                 "free-text authentication.")
    lines.append("- Only enrolment-fitted, user-specific thresholds are used; no "
                 "validation or test data influences thresholds or templates.")
    lines.append("- The formal test evaluation covers one frozen configuration. "
                 "The six-configuration comparison is validation-only.")
    lines.append("- BCH decoding is bounded-distance. No claim is made beyond the "
                 "guaranteed correction radius `t`; uncorrectable and miscorrected "
                 "attempts are reported separately.")
    lines.append("- Bootstrap confidence intervals resample users, not attempts.")
    lines.append("")
    lines.append("```powershell")
    lines.append("python -m pytest tests -q")
    lines.append("python -m src.experiments.run_e2 --config configs/config_e2.yaml")
    lines.append("```")
    lines.append("")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


__all__ = [
    "plot_hamming_distances",
    "plot_genuine_success",
    "plot_impostor_rate",
    "plot_parameter_comparison",
    "plot_latency",
    "write_report",
]
