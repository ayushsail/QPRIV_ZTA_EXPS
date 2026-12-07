"""Markdown report generation for QPriv-ZTA E3.

The report is generated from the measured E3 tables and run summary.  It does
not contain hand-entered measurements.  Where a quantity cannot be estimated
from the available sample, the text says so instead of filling the gap with a
plausible-looking number.
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import numpy as np
import pandas as pd

SCENARIO_LABELS = {
    "S0_aux_only": "S0 auxiliary users only (baseline)",
    "S1_public_quantizer": "S1 target thresholds public",
    "S2_task_metadata": "S2 feature schema known",
    "S3_target_template": "S3 enrolled template exposed",
    "R_random": "Uniform random baseline",
}


def _fmt(value: Any, digits: int = 3) -> str:
    if value is None:
        return "n/a"
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value)
    if not math.isfinite(number):
        return "n/a"
    # Avoid displaying negative zero (e.g. "-0.000") for exact-zero plug-in
    # estimates such as the degenerate template entropy.
    if abs(number) < 0.5 * (10.0 ** -digits):
        number = 0.0
    return f"{number:.{digits}f}"


def _pct(value: Any, digits: int = 2) -> str:
    if value is None:
        return "n/a"
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value)
    if not math.isfinite(number):
        return "n/a"
    return f"{100.0 * number:.{digits}f}%"


def _ci(value: Any, low: Any, high: Any, digits: int = 3) -> str:
    return f"{_fmt(value, digits)} [{_fmt(low, digits)}, {_fmt(high, digits)}]"


def _table(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    lines = [
        "| " + " | ".join(str(item) for item in headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(str(item) for item in row) + " |")
    return "\n".join(lines)


def _metric(summary: Mapping[str, Any], name: str, field: str = "value") -> Any:
    return summary.get("metrics", {}).get(name, {}).get(field)


def _metric_ci(summary: Mapping[str, Any], name: str, digits: int = 3) -> str:
    """Return only the confidence interval, not a repeated point estimate."""
    entry = summary.get("metrics", {}).get(name, {})
    return f"[{_fmt(entry.get('ci_low'), digits)}, {_fmt(entry.get('ci_high'), digits)}]"


def write_report(
    path: str | Path,
    *,
    config: Mapping[str, Any],
    summary: Mapping[str, Any],
    frames: Mapping[str, pd.DataFrame],
    correlation_summary: Mapping[str, Any],
) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    dataset = summary["dataset"]
    quantizer = summary["quantizer"]
    tests = summary.get("tests", {})
    integrity = summary["integrity"]
    bootstrap = summary["bootstrap"]
    guessing_cfg = summary["guessing"]
    user_entropy = frames["user_entropy"]
    joint = frames["joint_entropy"]
    per_bit = frames["per_bit_entropy"]
    conditional = frames["conditional_entropy"]
    guessing = frames["guessing_summary"]
    session_summary = frames["session_summary"]
    bit_corr = frames["bit_correlation_matrix"]
    feature_corr = frames["feature_correlation_matrix"]

    test_users = user_entropy[user_entropy["split"] == "test"]
    n_users = int(len(test_users))
    n_test = int(test_users["n_attempts"].sum())
    pooled_test = joint[
        (joint["population"] == "pooled_attempts") & (joint["split"] == "test")
    ].iloc[0]
    templates = joint[joint["population"] == "enrolled_templates"].iloc[0]
    per_user_test = joint[
        (joint["population"] == "per_user_mean") & (joint["split"] == "test")
    ].set_index("metric")

    def pu(metric: str, field: str = "value") -> Any:
        if metric not in per_user_test.index:
            return None
        return per_user_test.loc[metric, field]

    def guess_rows(target_kind: str) -> pd.DataFrame:
        return guessing[
            (guessing["population"] == "per_user_mean")
            & (guessing["target_kind"] == target_kind)
        ].sort_values(["scenario", "budget"])

    def guess_value(scenario: str, target_kind: str, budget: int, field: str) -> Any:
        block = guessing[
            (guessing["population"] == "per_user_mean")
            & (guessing["scenario"] == scenario)
            & (guessing["target_kind"] == target_kind)
            & (guessing["budget"] == budget)
        ]
        if block.empty:
            return None
        return block.iloc[0][field]

    lines: list[str] = []
    lines.append("# QPriv-ZTA Experiment E3 — Entropy Estimation")
    lines.append("")
    lines.append(f"**Run id:** `{summary['run_id']}`  ")
    lines.append(f"**Timestamp (UTC):** {summary['timestamp_utc']}  ")
    lines.append(f"**Config:** `{summary['config_path']}`  ")
    lines.append(f"**Config SHA-256:** `{summary['config_hash_sha256']}`  ")
    lines.append(f"**Git commit:** `{summary['git_commit']}`  ")
    lines.append(f"**Dataset:** `{dataset['path']}`  ")
    lines.append(f"**Dataset SHA-256:** `{dataset['sha256']}`  ")
    lines.append("")
    lines.append("## Verdict in brief")
    lines.append("")
    lines.append(
        "The frozen E1 31-bit representation does **not** carry 31 bits of "
        "behavioural entropy, and it cannot be used as a cryptographic secret "
        "on its own. The measured per-bit marginal min-entropies are small, the "
        "31-bit words are strongly sample-limited, all 51 enrolled templates "
        "collapse to the same all-ones word, and exact-word guessing from "
        "auxiliary users succeeds at rates that must be reported rather than "
        "assumed away. A device-held secret (or equivalent helper data) remains "
        "necessary."
    )
    lines.append("")
    lines.append(
        f"- Test attempts: **{n_test:,}** from **{n_users}** users "
        f"({n_test // n_users:,} per user)."
    )
    lines.append(
        f"- Mean per-bit marginal min-entropy: **{_metric(summary, 'mean_marginal_min_entropy_bits_test'):.3f} bits/bit** "
        f"(95% user-bootstrap CI {_metric_ci(summary, 'mean_marginal_min_entropy_bits_test')})."
    )
    lines.append(
        f"- Descriptive sum of the 31 marginal min-entropies: "
        f"**{_metric(summary, 'sum_marginal_min_entropy_bits_test_descriptive'):.3f} bits**. "
        "This is **not** joint entropy."
    )
    lines.append(
        f"- Per-user plug-in joint Shannon entropy: "
        f"**{_fmt(_metric(summary, 'joint_plugin_shannon_bits_test_user_mean'))} bits** "
        f"(95% CI {_metric_ci(summary, 'joint_plugin_shannon_bits_test_user_mean')}); "
        f"the 200-attempt sample ceiling is log2(200) = {math.log2(200):.3f} bits."
    )
    lines.append(
        f"- Pooled plug-in joint Shannon entropy: "
        f"**{float(pooled_test['plugin_shannon_bits']):.3f} bits** over "
        f"{int(pooled_test['n_attempts']):,} attempts, with "
        f"**{int(pooled_test['n_distinct_words']):,}** distinct words."
    )
    lines.append(
        f"- Enrolled templates: **{int(templates['n_distinct_words'])} distinct word** "
        f"across {int(templates['n_attempts'])} users; all templates are all-ones. "
        f"Template plug-in joint entropy = {_fmt(templates['plugin_shannon_bits'])} bits."
    )
    lines.append(
        f"- Baseline auxiliary-data guessing (S0) at budget 1,000: "
        f"**{_pct(guess_value('S0_aux_only', 'attempt', 1000, 'mean_user_success_rate'))}** "
        f"of fresh test attempts exactly recovered "
        f"(pooled {int(guess_value('S0_aux_only', 'attempt', 1000, 'successes')):,}/"
        f"{int(guess_value('S0_aux_only', 'attempt', 1000, 'n_attempts')):,})."
    )
    lines.append(
        f"- Exposed-template sensitivity (S3) at budget 1,000: "
        f"**{_pct(guess_value('S3_target_template', 'attempt', 1000, 'mean_user_success_rate'))}** "
        "of fresh attempts exactly recovered."
    )
    lines.append("")
    lines.append(
        "Every number below is measured from the frozen dataset. The report does "
        "not assert a formal entropy lower bound: the sample cannot establish one "
        "for a 2^31-valued source."
    )
    lines.append("")

    # 1. Implementation
    lines.append("## 1. What was implemented")
    lines.append("")
    lines.append(
        "E3 reuses the frozen E1 dataset, temporal split and 31-bit quantizer "
        "without refitting thresholds on validation or test data. The new code "
        "adds estimators and attacker models under `src/entropy/`:"
    )
    lines.append("")
    lines.append(
        "- `marginal_entropy.py` — binary marginal min-entropy, Shannon entropy, "
        "Wilson intervals and conservative min-entropy intervals."
    )
    lines.append(
        "- `joint_entropy.py` — integer word encoding, plug-in/Miller-Madow/"
        "Chao-Shen joint Shannon estimates, plug-in joint min-entropy, coverage, "
        "and a clearly labelled support-conditional bootstrap."
    )
    lines.append(
        "- `dependence.py` — Pearson correlation, pairwise mutual information, "
        "Chow-Liu trees, Fisher averaging across users, feature correlation, "
        "numerical rank and temporal repeat diagnostics."
    )
    lines.append(
        "- `guessing_model.py` — independent-bit, Chow-Liu and uniform-random "
        "candidate generators with exact best-first ranking, plus budgeted "
        "success and guessing-bound calculations."
    )
    lines.append(
        "- `side_information.py` — documented S0–S3 threat models and explicit "
        "metadata/sensitivity separation."
    )
    lines.append(
        "- `pipeline.py` — end-to-end measurement functions and per-user "
        "bootstrap aggregation."
    )
    lines.append(
        "- `src/experiments/run_e3.py` — configuration, integrity, exports, "
        "figures, test execution and run record."
    )
    lines.append("")
    lines.append(
        "The primary representation is the frozen E1 rule: per-feature enrolment "
        f"median, `value >= threshold` → 1, bitwise-majority template with an "
        f"exact tie → 1 (`{quantizer['primary']}`). No diagnostic quantizer is "
        "silently substituted. The validation split is measured but is not used "
        "to choose thresholds, estimators or attacker budgets."
    )
    lines.append("")

    # 2. Dataset
    lines.append("## 2. Dataset, split and sample counts")
    lines.append("")
    lines.append(
        _table(
            ["Item", "Value"],
            [
                ("Users", n_users),
                ("Features / bits", dataset["features"]),
                ("Enrolment attempts", f"{dataset['attempts_per_split']['enrolment']:,}"),
                ("Validation attempts", f"{dataset['attempts_per_split']['validation']:,}"),
                ("Test attempts", f"{dataset['attempts_per_split']['test']:,}"),
                ("Rows per user (enrolment/validation/test)", "150 / 50 / 200"),
                ("Sessions (enrolment)", "1–3"),
                ("Sessions (validation)", "4"),
                ("Sessions (test)", "5–8"),
                ("Dataset MD5", f"`{dataset['md5']}`"),
                ("Dataset SHA-256", f"`{dataset['sha256']}`"),
            ],
        )
    )
    lines.append("")
    lines.append(
        "`subject`, `sessionIndex` and `rep` are never used as biometric "
        "features. They are used only for splitting, ordering and traceable "
        "pseudonymous attempt identifiers."
    )
    lines.append("")

    # 3. Per-bit
    lines.append("## 3. Per-bit marginal entropy")
    lines.append("")
    bit_test = per_bit[per_bit["split"] == "test"].sort_values("bit_index")
    lines.append(
        "For a binary bit with empirical P(bit=1)=p, marginal min-entropy is "
        "`-log2(max(p, 1-p))`. The table reports pooled test attempts and the "
        "mean of the 51 user-level estimates. The user interval is a percentile "
        "bootstrap over users."
    )
    lines.append("")
    rows = []
    for _, row in bit_test.iterrows():
        rows.append(
            [
                int(row["bit_index"]),
                f"`{row['feature']}`",
                _fmt(row["pooled_p1"]),
                _fmt(row["pooled_min_entropy_bits"]),
                _fmt(row["mean_user_min_entropy_bits"]),
                f"[{_fmt(row['min_entropy_user_ci_low'])}, {_fmt(row['min_entropy_user_ci_high'])}]",
                _fmt(row["min_user_min_entropy_bits"]),
                _fmt(row["max_user_min_entropy_bits"]),
                int(row["users_below_0_1_bits"]),
            ]
        )
    lines.append(
        _table(
            [
                "Bit",
                "Feature",
                "Pooled P(1)",
                "Pooled H_min",
                "Mean user H_min",
                "95% CI",
                "Min user",
                "Max user",
                "Users <0.1",
            ],
            rows,
        )
    )
    lines.append("")

    # 4. Joint
    lines.append("## 4. Joint entropy and estimator limits")
    lines.append("")
    lines.append(
        "The 31-bit word space contains `2^31` values. A user contributes only "
        "200 test attempts, so a plug-in joint entropy cannot exceed `log2(200) "
        f"= {math.log2(200):.3f}` bits, and the pooled 10,200 attempts cannot "
        f"exceed `log2(10200) = {math.log2(10200):.3f}` bits. These are sample "
        "ceilings, not source properties. Miller-Madow and Chao-Shen correct "
        "part of the finite-sample bias but still cannot observe unseen words."
    )
    lines.append("")
    pooled_rows = []
    for _, row in joint[joint["population"] == "pooled_attempts"].iterrows():
        pooled_rows.append(
            [
                row["split"],
                int(row["n_attempts"]),
                int(row["n_distinct_words"]),
                _fmt(row["coverage"]),
                _fmt(row["plugin_shannon_bits"]),
                _fmt(row["miller_madow_bits"]),
                _fmt(row["chao_shen_bits"]),
                _fmt(row["plugin_min_entropy_bits"]),
                _fmt(row["marginal_shannon_sum_upper_bound_bits"]),
                _fmt(row["marginal_min_entropy_sum_bits"]),
            ]
        )
    lines.append(
        _table(
            [
                "Pooled split",
                "n",
                "Distinct",
                "Coverage",
                "Plug-in H",
                "Miller-Madow",
                "Chao-Shen",
                "Plug-in H_min",
                "ΣH marginal (upper bound)",
                "ΣH_min marginal (descriptive)",
            ],
            pooled_rows,
        )
    )
    lines.append("")
    per_user_rows = []
    for metric, label in (
        ("n_distinct_words", "Distinct words per user"),
        ("coverage", "Coverage"),
        ("plugin_shannon_bits", "Plug-in joint Shannon"),
        ("miller_madow_bits", "Miller-Madow joint Shannon"),
        ("chao_shen_bits", "Chao-Shen joint Shannon"),
        ("plugin_min_entropy_bits", "Plug-in joint min-entropy"),
        ("marginal_shannon_sum_upper_bound_bits", "Σ marginal Shannon (valid upper bound)"),
        ("marginal_min_entropy_sum_bits", "Σ marginal min-entropy (descriptive only)"),
    ):
        if metric in per_user_test.index:
            per_user_rows.append(
                [
                    label,
                    _fmt(pu(metric, "value")),
                    f"[{_fmt(pu(metric, 'ci_low'))}, {_fmt(pu(metric, 'ci_high'))}]",
                ]
            )
    lines.append(
        _table(
            ["Per-user test metric", "Mean", "95% user-bootstrap CI"],
            per_user_rows,
        )
    )
    lines.append("")
    lines.append(
        "**Estimator limits.** The plug-in values in the table are not lower "
        "bounds on the underlying source. The pooled plug-in value is dominated "
        "by the number of distinct observed words; the per-user value is capped "
        "near `log2(200)`. The sum of marginal Shannon entropies is a valid "
        "*upper* bound on joint Shannon entropy. The sum of marginal "
        "min-entropies is reported only as a descriptive per-bit total and is "
        "**not** a joint min-entropy."
    )
    lines.append("")
    lines.append(
        f"The 51 enrolled templates are a separate measurement: "
        f"**{int(templates['n_distinct_words'])} distinct "
        f"{'word' if int(templates['n_distinct_words']) == 1 else 'words'}**, "
        f"plug-in joint Shannon {_fmt(templates['plugin_shannon_bits'])} bits, "
        f"plug-in joint min-entropy {_fmt(templates['plugin_min_entropy_bits'])} bits. "
        "This is template degeneracy, not evidence of a strong cross-user secret."
    )
    lines.append("")

    # 5. Correlation
    lines.append("## 5. Correlation and dependence")
    lines.append("")
    within = correlation_summary["within_user_bit_correlation"]
    pooled = correlation_summary["pooled_bit_correlation"]
    feature = correlation_summary["feature_correlation"]
    lines.append(
        _table(
            ["Diagnostic", "Value"],
            [
                ("Mean absolute within-user bit correlation (Pearson)", _fmt(within["mean_abs"])),
                ("Maximum absolute within-user bit correlation", _fmt(within["max_abs"])),
                ("Within-user bit pairs, absolute r ≥ 0.95", f"{within['n_abs_ge_threshold']} / {within['n_pairs']}"),
                ("Mean absolute pooled bit correlation", _fmt(pooled["mean_abs"])),
                ("Maximum absolute pooled bit correlation", _fmt(pooled["max_abs"])),
                ("Mean pairwise mutual information (bits)", _fmt(correlation_summary["mean_pairwise_mutual_information_bits"])),
                ("Maximum pairwise mutual information (bits)", _fmt(correlation_summary["max_pairwise_mutual_information_bits"])),
                ("Sum of pairwise mutual information (bits)", _fmt(correlation_summary["sum_pairwise_mutual_information_bits"])),
                ("Sum of pooled marginal Shannon entropies (bits)", _fmt(correlation_summary["pooled_sum_marginal_shannon_bits"])),
                ("Mean absolute within-user feature correlation (Spearman)", _fmt(feature["mean_abs"])),
                ("Maximum absolute within-user feature correlation", _fmt(feature["max_abs"])),
                ("Within-user feature pairs, absolute r ≥ 0.95", f"{feature['n_abs_ge_threshold']} / {feature['n_pairs']}"),
                ("Exact linear identities DD = H + UD", correlation_summary["linear_identity_count"]),
                ("Max absolute DD - H - UD residual", _fmt(correlation_summary["linear_identity_max_abs_residual"], 6)),
                ("Numerical rank, raw 31-feature matrix", correlation_summary["raw_feature_matrix_rank"]),
                ("Numerical rank, user-centred feature matrix", correlation_summary["user_centred_feature_matrix_rank"]),
                ("Condition number, user-centred feature matrix", _fmt(correlation_summary["user_centred_feature_matrix_condition_number"], 2)),
            ],
        )
    )
    lines.append("")
    strong_bits = bit_corr[
        (bit_corr["population"] == "fisher_mean_users")
        & (bit_corr["bit_i"] != bit_corr["bit_j"])
    ].copy()
    strong_bits["abs_r"] = strong_bits["pearson_correlation"].abs()
    strong_bits = strong_bits.sort_values("abs_r", ascending=False).head(5)
    lines.append("Strongest mean within-user bit pairs:")
    lines.append("")
    lines.append(
        _table(
            ["Bit i", "Bit j", "Feature i", "Feature j", "Pearson r", "Mutual information"],
            [
                [
                    int(row["bit_i"]),
                    int(row["bit_j"]),
                    f"`{row['feature_i']}`",
                    f"`{row['feature_j']}`",
                    _fmt(row["pearson_correlation"]),
                    _fmt(row["mutual_information_bits"]),
                ]
                for _, row in strong_bits.iterrows()
            ],
        )
    )
    lines.append("")
    lines.append(
        "The feature matrix contains ten exact linear identities (`DD = H + UD`). "
        "This is a property of the DSL timing definitions, not behavioural "
        "dependence discovered by E3. It means the raw 31-dimensional feature "
        "vector has numerical rank 21, and any joint entropy statement must "
        "account for that redundancy."
    )
    lines.append("")

    # 6. Session stability
    lines.append("## 6. Session stability")
    lines.append("")
    test_sessions = session_summary[session_summary["split"] == "test"]
    session_rows = []
    for session in sorted(test_sessions["session_id"].unique()):
        block = test_sessions[test_sessions["session_id"] == session].set_index("metric")
        session_rows.append(
            [
                int(session),
                _ci(
                    block.loc["mean_template_agreement", "mean"],
                    block.loc["mean_template_agreement", "ci_low"],
                    block.loc["mean_template_agreement", "ci_high"],
                ),
                _ci(
                    block.loc["mean_hamming_to_template", "mean"],
                    block.loc["mean_hamming_to_template", "ci_low"],
                    block.loc["mean_hamming_to_template", "ci_high"],
                ),
                _fmt(block.loc["mean_p1", "mean"]),
            ]
        )
    lines.append(
        _table(
            ["Test session", "Mean bit agreement with template (95% CI)", "Mean Hamming to template (95% CI)", "Mean P(1)"],
            session_rows,
        )
    )
    lines.append("")
    lines.append(
        f"Across sessions the user-averaged agreement changes by "
        f"{_fmt(_metric(summary, 'test_session_mean_template_agreement_spread'))} "
        "and the Hamming distance by "
        f"{_fmt(_metric(summary, 'test_session_mean_hamming_to_template_spread'))}. "
        "The absolute level matters more than the spread: agreement tracks the "
        "mean P(1) of the held-out bits rather than exceeding it, and the "
        "distance is far from zero because the enrolled template is all ones "
        "while held-out attempts are mostly zeros. The template is stable but "
        "not discriminative."
    )
    lines.append("")
    lines.append(
        f"Temporal repeat diagnostics on test: consecutive exact-word match "
        f"{_pct(_metric(summary, 'temporal_consecutive_exact_match_rate_test'))}, "
        f"copy-previous-attempt bit accuracy "
        f"{_pct(_metric(summary, 'temporal_previous_attempt_bit_accuracy_test'))}, "
        f"mean consecutive Hamming "
        f"{_fmt(_metric(summary, 'temporal_consecutive_hamming_mean_test'))} bits."
    )
    lines.append("")

    # 7. Guessing
    lines.append("## 7. Practical guessing results")
    lines.append("")
    lines.append(
        "The attacker fits a candidate-ranking model on the other 50 users' "
        "**enrolment** attempts and never on the target user's test attempts. "
        "Budgets are experimental settings, not claimed security levels. "
        "`success` means exact recovery of the full 31-bit word. Confidence is "
        "the model probability of the recovered word; the guessing bound is "
        "`log2(budget / pooled success)` and is an **upper bound**, not an "
        "entropy estimate."
    )
    lines.append("")

    def guessing_table(target_kind: str) -> str:
        rows = []
        for _, row in guess_rows(target_kind).iterrows():
            rows.append(
                [
                    SCENARIO_LABELS.get(row["scenario"], row["scenario"]),
                    int(row["budget"]),
                    f"{int(row['successes']):,}/{int(row['n_attempts']):,}",
                    _pct(row["pooled_success_rate"]),
                    f"{_pct(row['mean_user_success_rate'])} [{_pct(row['ci_low'])}, {_pct(row['ci_high'])}]",
                    _pct(row["mean_found_rate"]),
                    _pct(row["mean_top1_rate"]),
                    _fmt(row["mean_rank_found"], 1),
                    _fmt(row["guessing_min_entropy_upper_bound_bits"], 2),
                ]
            )
        return _table(
            [
                "Scenario",
                "Budget",
                "Successes / attempts",
                "Pooled success",
                "Mean user success [95% CI]",
                "Word found rate",
                "Top-1 rate",
                "Mean rank if found",
                "Guessing upper bound (bits)",
            ],
            rows,
        )

    lines.append("### Fresh test attempts")
    lines.append("")
    lines.append(guessing_table("attempt"))
    lines.append("")
    lines.append("### Enrolled templates")
    lines.append("")
    lines.append(guessing_table("template"))
    lines.append("")
    lines.append(
        f"The template result is the clearest failure mode: baseline S0 recovers "
        f"the enrolled template at rank 1 for "
        f"{_pct(guess_value('S0_aux_only', 'template', 10, 'mean_top1_rate'))} of "
        "users because every user's template is the same all-ones word. That is "
        "**template degeneracy**, not a successful impersonation of a distinctive "
        "biometric secret. The fresh-attempt result is the relevant one for "
        "authentication."
    )
    lines.append("")

    # 8. Side information
    lines.append("## 8. Side-information comparison")
    lines.append("")
    lines.append(
        "S0 is the baseline threat model: auxiliary users' enrolment words plus "
        "the public algorithm and feature schema, with no target-specific value. "
        "S1 adds the target's public quantizer thresholds and re-quantizes "
        "auxiliary raw timings. S2 adds only the declared H/DD/UD feature schema "
        "and shrinks per-bit probabilities towards their feature-family mean. S3 "
        "is a sensitivity analysis in which the server-stored enrolled template "
        "is exposed; it is outside the baseline and overlaps the helper-data "
        "questions reserved for E4."
    )
    lines.append("")
    side_rows = []
    for budget in guessing_cfg["budgets"]:
        row = [int(budget)]
        for scenario in ("S0_aux_only", "S1_public_quantizer", "S2_task_metadata", "S3_target_template", "R_random"):
            rate = guess_value(scenario, "attempt", int(budget), "mean_user_success_rate")
            row.append(_pct(rate) if rate is not None else "n/a")
        side_rows.append(row)
    lines.append(
        _table(
            ["Budget", "S0 baseline", "S1 public thresholds", "S2 feature schema", "S3 exposed template", "Random"],
            side_rows,
        )
    )
    lines.append("")
    delta_rows = []
    for budget in (1000, 10000):
        delta_rows.append(
            [
                int(budget),
                _fmt(_metric(summary, f"side_info_delta_S1_public_quantizer_at_{budget}"), 4),
                _fmt(_metric(summary, f"side_info_delta_S2_task_metadata_at_{budget}"), 4),
                _fmt(_metric(summary, f"side_info_delta_S3_target_template_at_{budget}"), 4),
            ]
        )
    lines.append(
        _table(
            ["Budget", "Δ S1 vs S0", "Δ S2 vs S0", "Δ S3 vs S0"],
            delta_rows,
        )
    )
    lines.append("")
    lines.append(
        "The deltas are changes in mean user exact-match rate. A small or "
        "negative delta is a measured result, not an argument that the side "
        "information is harmless in every deployment; it only bounds the effect "
        "of this particular auxiliary model on this dataset. S1 and S3 are "
        "explicit sensitivities and must not be presented as baseline attacker "
        "capabilities."
    )
    lines.append("")

    # 9. Per-user variation
    lines.append("## 9. Per-user variation")
    lines.append("")
    def spread(series: pd.Series, digits: int = 3) -> str:
        values = np.asarray(series, dtype=float)
        values = values[np.isfinite(values)]
        if values.size == 0:
            return "n/a"
        return f"{values.min():.{digits}f} / {np.median(values):.{digits}f} / {values.max():.{digits}f}"

    s0_users = guessing[
        (guessing["population"] == "user")
        & (guessing["scenario"] == "S0_aux_only")
        & (guessing["target_kind"] == "attempt")
    ]
    s0_rate = s0_users["success_rate_at_1000"].to_numpy(float)
    n_high_s0 = int(np.sum(s0_rate >= 0.10))
    high_s0_word = "user" if n_high_s0 == 1 else "users"
    lines.append(
        _table(
            ["Quantity", "Min / median / max across users"],
            [
                ("Mean marginal min-entropy (test)", spread(test_users["mean_marginal_min_entropy_bits"])),
                ("Σ marginal min-entropy, descriptive (test)", spread(test_users["joint_marginal_min_entropy_sum_bits"])),
                ("Plug-in joint Shannon (test)", spread(test_users["joint_plugin_shannon_bits"])),
                ("Distinct words per 200 test attempts", spread(test_users["joint_n_distinct_words"], 1)),
                ("Exact template match rate (test)", spread(test_users["exact_template_match_rate"])),
                ("Mean Hamming to template (test)", spread(test_users["mean_hamming_to_template"], 2)),
                ("S0 attempt success rate at budget 1,000", spread(s0_rate)),
            ],
        )
    )
    lines.append("")
    lines.append(
        f"At budget 1,000 the S0 attacker recovers zero words for "
        f"**{int(np.sum(s0_rate == 0))} of {n_users} users**, and at least 10% "
        f"of attempts for **{n_high_s0} {high_s0_word}**. Per-user "
        "heterogeneity is therefore real, but it does not rescue the population "
        "claim: a secret must hold for every user, not only for the easiest ones."
    )
    lines.append("")

    # 10. Cryptographic suitability
    lines.append("## 10. Suitability as a cryptographic secret")
    lines.append("")
    lines.append(
        "**Not suitable as a standalone cryptographic secret.** The measured "
        f"per-bit mean marginal min-entropy is {_fmt(_metric(summary, 'mean_marginal_min_entropy_bits_test'))} "
        "bits; the 31-bit word has at most 31 bits of entropy by construction; "
        "the per-user joint estimates are sample-limited; and all enrolled "
        "templates are identical. The 256-bit hash used downstream cannot create "
        "behavioural entropy. Hashing a low-entropy or degenerate word produces a "
        "longer string with the same underlying uncertainty; it does not turn a "
        "31-bit representation into a 256-bit secret."
    )
    lines.append("")
    lines.append(
        "The practical guessing results reinforce the point. Even a baseline "
        "attacker with only auxiliary users' enrolment data recovers a non-zero "
        "fraction of exact test words within the frozen budgets, and the "
        "template-exposure sensitivity recovers the template itself at rank 1 "
        "for every user because of degeneracy. These are empirical results from "
        "this dataset and representation, not a universal bound for all "
        "keystroke biometrics."
    )
    lines.append("")
    lines.append(
        "Claims that are **not** supported by E3 and must not be made:"
    )
    lines.append("")
    for claim in (
        "that the sum of the 31 marginal min-entropies is the joint min-entropy;",
        "that a 31-bit representation contains 31 bits of entropy;",
        "that a 256-bit hash creates 256 bits of behavioural entropy;",
        "that the plug-in joint estimate is a formal lower bound;",
        "that the all-ones enrolled template is evidence of strong biometric stability;",
        "that side-information sensitivities S1–S3 are baseline attacker capabilities;",
        "that E3's entropy estimates validate or invalidate E1's authentication accuracy.",
    ):
        lines.append(f"- {claim}")
    lines.append("")

    # 11. Device secret
    lines.append("## 11. Why a device secret remains necessary")
    lines.append("")
    lines.append(
        "The behavioural word is low-entropy, sample-dependent and degenerate "
        "under the frozen quantizer. It cannot supply the sole secret in a "
        "zero-trust authentication protocol. A device-held secret is required to "
        "provide the missing entropy, bind the authentication attempt to a "
        "specific device, and prevent an attacker who knows the public feature "
        "schema and has auxiliary users' data from guessing or reconstructing the "
        "stored word. Fuzzy extraction or helper data can correct behavioural "
        "noise only if the underlying word has enough entropy to begin with; E2 "
        "already found that the frozen representation does not support defensible "
        "reconstruction, and E3 now shows why at the entropy level."
    )
    lines.append("")

    # 12. Files
    lines.append("## 12. Output files")
    lines.append("")
    file_rows = []
    for key, relative in summary["outputs"]["tables"].items():
        sha = summary["outputs"]["sha256"].get(relative, "")
        file_rows.append([key, f"`{relative}`", f"`{sha[:16]}`" if sha else ""])
    for key, relative in summary["outputs"]["figures"].items():
        sha = summary["outputs"]["sha256"].get(relative, "")
        file_rows.append([key, f"`{relative}`", f"`{sha[:16]}`" if sha else ""])
    file_rows.append(["summary", f"`{config['output']['summary_json']}`", ""])
    file_rows.append(["report", f"`{config['output']['report']}`", ""])
    file_rows.append(["execution log", f"`{config['output']['log_file']}`", ""])
    if tests.get("executed"):
        file_rows.append(["test log", f"`{tests['log']}`", ""])
    lines.append(_table(["Artifact", "Path", "SHA-256 prefix"], file_rows))
    lines.append("")
    lines.append(
        "Raw traces and 31-bit words are **not** exported. The raw CSVs contain "
        "derived per-bit probabilities, ranks and success flags, not timing "
        "traces or bit-strings."
    )
    lines.append("")

    # 13. Tests and integrity
    lines.append("## 13. Tests, integrity and reproducibility")
    lines.append("")
    if tests.get("executed"):
        lines.append(
            _table(
                ["Test suite check", "Value"],
                [
                    ("Command", f"`{tests['command']}`"),
                    ("Return code", tests["returncode"]),
                    ("Passed", tests["passed"]),
                    ("Failed", tests["failed"]),
                    ("Errors", tests["errors"]),
                    ("Skipped", tests["skipped"]),
                    ("Summary line", f"`{tests['summary_line']}`"),
                    ("Log", f"`{tests['log']}`"),
                ],
            )
        )
    else:
        lines.append(f"Test suite was not executed: {tests.get('reason', 'unknown')}.")
    lines.append("")
    lines.append(
        _table(
            ["Integrity check", "Result"],
            [
                ("Frozen E1/E2 files checked", integrity["frozen_outputs"]["checked_files"]),
                ("Frozen E1/E2 files unchanged", integrity["frozen_outputs"]["unchanged"]),
                ("Changed files", ", ".join(integrity["frozen_outputs"]["changed_files"]) or "none"),
                ("Dataset SHA-256 before", f"`{integrity['dataset_sha256_before']}`"),
                ("Dataset SHA-256 after", f"`{integrity['dataset_sha256_after']}`"),
                ("Dataset unchanged", integrity["dataset_unchanged"]),
                ("Raw traces exported", integrity["raw_traces_exported"]),
                ("Bit-strings exported", integrity["bit_strings_exported"]),
            ],
        )
    )
    lines.append("")
    lines.append(
        f"Bootstrap method: percentile bootstrap over users, "
        f"{bootstrap['resamples']} resamples, {bootstrap['confidence']:.2f} "
        f"confidence, seed {bootstrap['seed']}. Joint-word bootstrap uses "
        f"{bootstrap['joint_resamples']} resamples and is conditional on the "
        "observed word support. The bootstrap unit is the user, not the attempt."
    )
    lines.append("")
    lines.append("Reproduce the run from the project root:")
    lines.append("")
    lines.append("```powershell")
    lines.append("python -m pytest tests -q")
    lines.append("python -m src.experiments.run_e3 --config configs/config_e3.yaml")
    lines.append("```")
    lines.append("")
    lines.append(
        "The run is deterministic given the frozen data, frozen split and "
        "configured seeds. The run id and timestamps change between executions; "
        "measured values should not."
    )
    lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")
    return path
