"""Markdown report for QPriv-ZTA E4 (helper-data leakage)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

import pandas as pd


def _fmt(value: Any, digits: int = 4) -> str:
    if value is None:
        return "n/a"
    try:
        if pd.isna(value):
            return "n/a"
    except Exception:
        pass
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def _df_to_md(frame: pd.DataFrame, max_rows: int = 40) -> str:
    if frame.empty:
        return "_No rows._"
    view = frame.head(max_rows).copy()
    cols = [str(c) for c in view.columns]
    lines = [
        "| " + " | ".join(cols) + " |",
        "| " + " | ".join(["---"] * len(cols)) + " |",
    ]
    for _, row in view.iterrows():
        cells = []
        for col in cols:
            value = row[col]
            if isinstance(value, float):
                cells.append(_fmt(value))
            else:
                cells.append(str(value))
        lines.append("| " + " | ".join(cells) + " |")
    if len(frame) > max_rows:
        lines.append(f"\n_({len(frame) - max_rows} more rows omitted)_")
    return "\n".join(lines)


def write_report(
    path: Path,
    *,
    config: Mapping[str, Any],
    summary: Mapping[str, Any],
    frames: Mapping[str, pd.DataFrame],
    scenario_headline: pd.DataFrame,
    entropy_comparison: pd.DataFrame,
) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    s = summary
    dataset = s.get("dataset", {})
    quant = s.get("quantizer", {})
    bch = s.get("bch", {})
    structural = s.get("structural_leakage", {})
    link = s.get("linkability", {}).get("results", {})
    deps = s.get("dependencies", {})
    tests = s.get("tests", {})
    integrity = s.get("integrity", {})

    lines: list[str] = []
    lines.append("# E4 — Helper-Data Leakage Report")
    lines.append("")
    lines.append(f"- Run ID: `{s.get('run_id', '')}`")
    lines.append(f"- Timestamp (UTC): `{s.get('timestamp_utc', '')}`")
    lines.append(f"- Config hash: `{s.get('config_hash_sha256', '')}`")
    lines.append(f"- Git commit: `{s.get('git_commit', '')}`")
    lines.append("")

    lines.append("## 1. Scope and integrity")
    lines.append("")
    lines.append("- Frozen E1 dataset/split/quantizer and frozen E2 BCH configuration were reused.")
    lines.append("- Attacker models were fitted on auxiliary users' enrolment data only; target test attempts were used for scoring only (`target_test_attempts_used_in_fit=0`).")
    lines.append("- No raw traces, bit strings, templates, codewords, device secrets, commitment values, or reconstructed secrets were exported.")
    lines.append(f"- Frozen E1/E2/E3 outputs unchanged: `{integrity.get('frozen_outputs', {}).get('unchanged', False)}`.")
    lines.append(f"- Dataset unchanged: `{integrity.get('dataset_unchanged', False)}`.")
    lines.append("")

    lines.append("## 2. Dependency audit")
    lines.append("")
    lines.append(f"- `13ExperimentsGuide.md` present: `{deps.get('experiments_guide_present', False)}`. {deps.get('experiments_guide_note', '')}")
    lines.append(f"- Commitment implementation present before E4 reference module: `{deps.get('commitment_implementation_present_before_e4', False)}`.")
    lines.append(f"- Commitment construction used: `{deps.get('commitment', {}).get('construction', '')}` — {deps.get('commitment', {}).get('status', '')}")
    lines.append("- The commitment results measure verification structure (availability of `s`), not a Poseidon/final QPriv-ZTA commitment.")
    lines.append("")

    lines.append("## 3. Dataset / split / configuration")
    lines.append("")
    lines.append(f"- Dataset: `{dataset.get('path', '')}`")
    lines.append(f"- MD5: `{dataset.get('md5', '')}`")
    lines.append(f"- SHA-256: `{dataset.get('sha256', '')}`")
    lines.append(f"- Users: {dataset.get('users', 'n/a')}, features: {dataset.get('features', 'n/a')}")
    lines.append(f"- Attempts per split: {dataset.get('attempts_per_split', {})}")
    lines.append(f"- Quantizer: `{quant.get('primary', '')}` (bit_rule={quant.get('bit_rule', '')}, majority_tie={quant.get('majority_tie', '')})")
    lines.append(f"- BCH: `{bch.get('name', '')}` (n={bch.get('n','')}, k={bch.get('k','')}, d={bch.get('d','')}, t={bch.get('t','')}, selected_by={bch.get('selected_by','')}, defensible={bch.get('defensible','')})")
    lines.append(f"- BCH note: {bch.get('note', '')}")
    lines.append("")

    lines.append("## 4. Measured template degeneracy (critical)")
    lines.append("")
    lines.append(f"- Unique enrolled templates: {quant.get('unique_templates', 'n/a')} / {quant.get('n_templates', 'n/a')}")
    lines.append(f"- All templates all-ones: `{quant.get('all_templates_all_ones', False)}`")
    lines.append(f"- Template ones range: {quant.get('template_ones_min', 'n/a')}..{quant.get('template_ones_max', 'n/a')}")
    lines.append("")
    lines.append("Interpretation: under the frozen E1 median_ge_tie1 quantizer, every enrolled template is identical. Therefore template-recovery and linkability metrics hit a ceiling for *every* attacker view; helper data cannot be shown to add template leakage in this pipeline. This is reported as a measured limitation, not hidden.")
    lines.append("")

    lines.append("## 5. Attacker scenarios")
    lines.append("")
    views = frames.get("raw_attacker_views", pd.DataFrame())
    if not views.empty:
        cols = [c for c in ["scenario","label","public_or_server_stored","uses_public_quantizer","uses_helper_data","uses_commitment","uses_device_secret","uses_multiple_records","notes"] if c in views.columns]
        lines.append(_df_to_md(views[cols]))
    lines.append("")

    lines.append("## 6. Scenario headline comparison")
    lines.append("")
    if not scenario_headline.empty:
        show = [c for c in ["scenario","target_kind","success_at_10","success_at_100","success_at_1000","success_at_10000","template_hamming","posterior_entropy_bits","bch_word_recovered","commitment_verified_count","commitment_recovery_correct"] if c in scenario_headline.columns]
        lines.append(_df_to_md(scenario_headline[show], max_rows=20))
    lines.append("")

    lines.append("## 7. Structural helper-data analysis")
    lines.append("")
    lines.append(f"- BCH coset size (2^k): {structural.get('coset_size', 'n/a')} (k={structural.get('code_k','n/a')})")
    lines.append(f"- Template min-entropy upper bound before device-secret compromise: {structural.get('template_min_entropy_upper_bound_bits', 'n/a')} bits (structural, k-bit coset ambiguity).")
    lines.append(f"- Template min-entropy after device-secret compromise (given P,C,s and binding commitment): {structural.get('template_min_entropy_after_device_secret_bits', 'n/a')} bits (structural).")
    lines.append(f"- Same-user P1 XOR P2 is codeword rate: {_fmt(structural.get('same_user_xor_is_codeword_rate'))}")
    lines.append(f"- Different-user P1 XOR P2 is codeword rate: {_fmt(structural.get('different_user_xor_is_codeword_rate'))}")
    lines.append(f"- Same-user codeword collision rate (k=1, independent draws): {_fmt(structural.get('same_user_codeword_collision_rate'))}")
    lines.append("")
    lines.append("Interpretation: for the code-offset construction, `P1 XOR P2 = (w XOR c1) XOR (w XOR c2) = c1 XOR c2`. Since BCH codes are linear, this XOR is always a codeword for same-user records. For different users, `P1 XOR P2 = (w1 XOR w2) XOR (c1 XOR c2)` is a codeword only when `w1 XOR w2` is a codeword. In this dataset all templates are identical, so the XOR is a codeword for both same-user and different-user pairs — making XOR-syndrome linkability uninformative. This is a measured consequence of template degeneracy plus the linear code-offset construction, not a general proof of unlinkability.")
    lines.append("")

    lines.append("## 8. Linkability (E: multiple independent helper records)")
    lines.append("")
    for key, row in link.items():
        lines.append(f"- **{key}**: AUC={_fmt(row.get('auc'))} (CI {_fmt(row.get('auc_ci_low'))}-{_fmt(row.get('auc_ci_high'))}), balanced_acc={_fmt(row.get('balanced_accuracy'))}, TPR={_fmt(row.get('tpr'))} (CI {_fmt(row.get('tpr_ci_low'))}-{_fmt(row.get('tpr_ci_high'))}), FPR={_fmt(row.get('fpr'))} (CI {_fmt(row.get('fpr_ci_low'))}-{_fmt(row.get('fpr_ci_high'))}), n={row.get('n_pairs')}")
    lines.append("")
    lines.append("Note: a linkability AUC near 0.5 here reflects identical enrolled templates under the frozen quantizer and the resulting codeword-level structure; it must NOT be interpreted as a general proof that independent enrolments are unlinkable in other quantizer/code settings.")
    lines.append("")

    lines.append("## 9. One vs two helper records")
    lines.append("")
    helper = s.get('helper_records', {})
    for cond, row in helper.items():
        lines.append(f"- **{cond}**: users={row.get('n_users')}, candidate_count_mean={_fmt(row.get('candidate_count_mean'))}, intersection_count_mean={_fmt(row.get('intersection_count_mean'))}, rank1_rate={_fmt(row.get('rank1_rate'))}, posterior_entropy_bits_mean={_fmt(row.get('posterior_entropy_bits_mean'))}, codeword_recovered_rate={_fmt(row.get('bch_word_recovered_rate'))}")
    lines.append("")

    lines.append("## 10. Entropy comparison with E3")
    lines.append("")
    if not entropy_comparison.empty:
        show = [c for c in ["e4_metric","e4_value","e4_ci_low","e4_ci_high","e3_metric","e3_value","difference_e4_minus_e3","note"] if c in entropy_comparison.columns]
        lines.append(_df_to_md(entropy_comparison[show], max_rows=20))
    lines.append("")
    lines.append("All entropy values are empirical/structural estimates, not formal security proofs or guaranteed lower bounds.")
    lines.append("")

    lines.append("## 11. Tests")
    lines.append("")
    lines.append(f"- Command: `{tests.get('command','')}`")
    lines.append(f"- Passed: {tests.get('passed','n/a')}, failed: {tests.get('failed','n/a')}, errors: {tests.get('errors','n/a')}, skipped: {tests.get('skipped','n/a')}")
    lines.append(f"- Summary: `{tests.get('summary_line','')}`")
    lines.append(f"- Log: `{tests.get('log','')}`")
    lines.append("")

    lines.append("## 12. Limitations")
    lines.append("")
    for note in s.get("notes", []):
        lines.append(f"- {note}")
    lines.append("- `13ExperimentsGuide.md` was absent; E4 followed the task specification and existing E1-E3 conventions.")
    lines.append("- No Poseidon/final QPriv-ZTA commitment implementation exists in the repository; E4 used a labelled SHA-256 reference commitment to measure verification structure.")
    lines.append("- The frozen quantizer degeneracy (all identical templates) dominates template-recovery and linkability outcomes; this is a property of the current pipeline, not an E4 tuning choice.")
    lines.append("- E4 does not claim cryptographic security of the 31-bit representation.")
    lines.append("")

    lines.append("## 13. Conclusion / go-no-go")
    lines.append("")
    lines.append("- **Helper-data exposure (normal C/D, s unavailable):** The helper record exposes a coset of size 2^k (here 2). For this frozen BCH (k=1) that is a 1-bit structural ambiguity before device-secret compromise. Under the current degenerate quantizer, empirical template recovery is already at ceiling without helper data, so E4 cannot show *additional* empirical template leakage; the structural coset constraint is the measurable exposure.")
    lines.append("- **Commitment exposure (D, no s):** Without `s`, the commitment is not a verification oracle for codeword candidates (measured by commitment_verified_count=0 in the normal scenario). It does not improve recovery over C in the tested model.")
    lines.append("- **Device-secret compromise (D_compromised):** With `s`, the commitment+helper allows exact verification of the coset candidate (structural/empirical recovery as measured). This is a stronger compromise scenario and must be treated separately.")
    lines.append("- **Multiple enrolments linkable?** Not demonstrably by the XOR-syndrome/codeword test in this dataset because all templates are identical; both same-user and different-user XORs are codewords. This is NOT evidence of general unlinkability.")
    lines.append("- **Go/No-Go:** NO-GO for claiming helper-data safety from this evidence. The frozen quantizer degeneracy and BCH_31_1_t15 (E2 not defensible) mean the current construction is not defensible as evaluated. The code-offset helper data structurally constrains the template to a 2-candidate coset (k=1), and device-secret compromise collapses that ambiguity. The construction needs redesign (non-degenerate quantizer, defensible BCH regime, and a specified commitment/secret-handling design) before security claims.")
    lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")
    return path
