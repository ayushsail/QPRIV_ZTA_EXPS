# QPriv-ZTA — Experiment E1 Validation and Technical Audit

**Independent technical review of the behavioral-accuracy baseline**

| Document control | |
|---|---|
| Paper | QPriv-ZTA: A Privacy-Preserving Behavioral Biometric Continuous Authentication Framework for Zero Trust Architectures Using Post-Quantum Key Establishment |
| Experiment audited | E1 — Behavioral Accuracy |
| Run ID | `E1_20261202T184428Z_e96c2c` |
| Code commit used for the run | `96dac8c54806bc9ecf31c955a56e53ab61de1f8e` |
| Dataset | CMU Keystroke Dynamics Benchmark (`DSL-StrongPasswordData.csv`) |
| Dataset MD5 | `470235f96568f28f9ea0da62234ec857` |
| Dataset SHA-256 | `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33` |
| Test split | Sessions 5–8; 51 users; 10,200 genuine + 510,000 impostor trials |
| Test suite | 68 passed |
| Audit date | 3 December 2026 |
| Overall verdict | **Valid after minor corrections — reporting/reanalysis level; no distance-model rerun** |

> **Scope.** E1 is a classifier/matcher-only behavioral baseline. It does not validate the fuzzy extractor, helper data, ZKP, ML-KEM, ML-DSA or the complete QPriv-ZTA framework. The CMU dataset contains fixed-password attempts, not continuous free-text sessions; no false-accepts-per-hour or real-time detection claim is made.

<div class="page-break"></div>

## Contents

1. Audit basis
2. Part 1 — Overall E1 Validation
3. Part 2 — Detailed Verification Table
4. Part 3 — Model Performance Analysis
5. Part 4 — Specific Corrections Required
6. Part 5 — Decision: Repeat or Proceed?
7. Part 6 — Additional Data Required
8. Summary for the research team

<div class="page-break"></div>

# Audit basis

I audited the actual E1 repository, not only the summary table. Evidence inspected:

- Run ID `E1_20261202T184428Z_e96c2c`, code commit `96dac8c`
- `src/` implementation, `configs/config.yaml`, `configs/split_manifest.csv`
- `results/raw/E1_scores.csv` — 520,200 test rows
- `results/processed/E1_user_metrics.csv` — 204 rows (51 users × 4 models)
- `results/processed/E1_aggregate_metrics.csv`, `results/E1_summary.json`, `results/E1_report.md`
- logs, environment report, timings, figures
- Dataset MD5 `470235f96568f28f9ea0da62234ec857` and SHA-256 verified
- Test suite: 68 passed

The four rows in the supplied summary table reproduce exactly from the repository. Supplementary calculations below — balanced accuracy, pooled-versus-macro comparisons and paired bootstrap — were recomputed from the existing predictions. No predictions or thresholds were changed.

---

# Part 1 — Overall E1 Validation

**Verdict: Valid after minor corrections — reporting/reanalysis corrections, not a rerun of the distance models.**

The core experimental discipline is sound:

- The dataset is the official CMU file: 51 users, 8 sessions, 50 repetitions, 31 timing features, 20,400 rows.
- The split is correctly temporal: sessions 1–3 enrolment/model fitting, session 4 validation/threshold selection, sessions 5–8 test.
- Scalers, covariance, quantizer thresholds and templates are fitted on enrolment only.
- The acceptance threshold is selected on validation only and frozen before test scoring.
- FAR, FRR, EER and ROC-AUC are calculated correctly, with the correct score direction.
- The three distance models show a real behavioral signal, with AUC confidence intervals entirely above 0.5.

However, the current results presentation has two material problems:

1. **Accuracy is misleading.** The test set is 200 genuine versus 10,000 impostor attempts per user. A trivial “reject everything” classifier achieves **98.04% accuracy**. The reported 86.01–89.21% accuracies are therefore *below* the trivial baseline. Accuracy must be removed as a headline metric or replaced with balanced accuracy plus the baseline.
2. **The 31-bit Hamming branch is a degenerate negative result, not a viable model.** The frozen median/`>=`/tie-to-1 rule mathematically forces an all-ones template for every user. The Hamming results are correctly computed but show that the representation is unusable. They must be reported as a negative finding and must not be carried into E2 unchanged.

The distance-model predictions themselves do not need to be recalculated. The needed work is derived-metric recalculation, table relabelling, added uncertainty analysis, and a separate quantizer redesign before E2.

---

# Part 2 — Detailed Verification Table

| Validation criterion | Status | Issue identified | Required action |
|---|---|---|---|
| Dataset: 51 users, 8 sessions, 50 reps, 31 features, 20,400 rows | **PASS** | Official CMU CSV; MD5/SHA-256 match; no missing or duplicate dataset keys | Cite dataset paper and hash in the paper |
| Session split 1–3 / 4 / 5–8 | **PASS** | Manifest counts: 7,650 enrolment, 2,550 validation, 10,200 test; 150/50/200 per user | None |
| Test isolation from model fitting | **PASS** | Scalers, covariance and quantizer thresholds fitted on enrolment only | None |
| Test isolation from threshold tuning | **PASS** | Threshold selected on validation only; test distances computed after `set_threshold()` | None |
| Overlap or duplicate leakage | **PASS** | Dataset keys unique; manifest is disjoint; 520,200 raw rows unique by target+source+session+trial | Document the intentional impostor reuse |
| Per-user authentication scenario | **PASS** | One-class model per target user; other 50 users used as impostors | State that this is known-user verification, not open-set identification |
| FAR definition | **PASS** | Per user: FP / (FP + TN) | None |
| FRR definition | **PASS** | Per user: FN / (FN + TP) | None |
| Genuine/impostor label polarity | **PASS** | Genuine = 1, impostor = 0; distance larger = more dissimilar | None |
| ROC-AUC score direction | **PASS** | `roc_auc_score(y, -distance)`, genuine as positive class | None |
| EER calculation | **PASS** | Interpolated FAR = FRR point on the ROC; correct implementation | Clearly label test EER as descriptive, not the deployed operating point |
| Accuracy arithmetic | **PASS** | `(TP + TN) / N` per user, then macro-averaged | Keep arithmetic, but see next row |
| Accuracy interpretation under 1:50 imbalance | **FAIL** | Always-reject baseline = 98.04%; reported 86.01–89.21% is below the trivial baseline | Remove accuracy from headline claims; report balanced accuracy and the 98.04% baseline |
| Class imbalance effect on FAR/FRR/EER/AUC | **PASS** | These are class-conditional or rank-based and are not dominated by the 1:50 ratio | Use FAR/FRR/EER/AUC as primary metrics |
| Macro-averaging across 51 users | **PASS** | Equal-weight mean of per-user metrics; correct for “average user” | State macro-average explicitly; do not mix with pooled metrics |
| Hamming distance direction | **PASS** | 0 = identical, 31 = different; lower = closer; AUC uses `-distance` | Never flip the sign to force AUC above 0.5 |
| Hamming bit generation consistency | **PASS** | Median thresholds fitted on enrolment; unchanged for validation/test; majority template | None for the implementation |
| Hamming representation validity | **FAIL** | All-ones template for 51/51 users; mean bit agreement 0.5024; 31/31 bits unstable; genuine mean distance 18.89 > impostor 16.98; AUC 0.4026 | Report as a negative finding; redesign before E2; add a degeneracy guard |
| Hamming poor performance: implementation error? | **PASS** | Hamming and AUC orientation are correct; the negative result follows from the degenerate rule | Do not “fix” the result by changing the score direction |
| Threshold selection method | **PASS** | Validation FAR=FRR interpolation, then frozen | Document interpolation and coarse validation FRR resolution |
| Same threshold used for FAR, FRR and accuracy | **PASS** | `evaluate_threshold()` uses one frozen threshold for all three | Label these three columns as “at frozen threshold” |
| Mahalanobis preselected as primary | **PASS** | `primary: mahalanobis` was present in the config committed before the run; no evidence of test-based selection | State the pre-registration explicitly in the paper |
| Post-hoc switch to Manhattan | **PASS** | Current report retains Mahalanobis as primary; switching now would be test-based selection bias | Keep Mahalanobis primary; report Manhattan as secondary; pre-register any future switch |
| Ridge hyperparameter sensitivity | **INSUFFICIENT EVIDENCE** | `ridge_relative = 1e-3` fixed a priori; no sensitivity sweep | Add a sensitivity analysis or state it as a limitation |
| User-level bootstrap confidence intervals | **PASS** | 2,000 resamples, 95% percentile, resampling users not attempts | Add the CIs to the paper table |
| Per-user dispersion | **PASS** | Per-user CSV; Mahalanobis EER range 1.00–43.50%, median 16.81%, SD 9.70 pp | Include worst-user discussion in the paper |
| Within-user dependence | **INSUFFICIENT EVIDENCE** | 200 genuine attempts/user are clustered within 4 sessions; per-user rates treat attempts as independent; no cluster-robust per-user CIs | Describe per-user rates as descriptive; use session/user cluster bootstrap for inferential per-user CIs |
| Model-ranking significance | **INSUFFICIENT EVIDENCE** | Marginal CIs overlap; original report performed no paired test | Add a paired user bootstrap; audit results are given in Part 3 |
| Impostor independence | **PASS** | 510,000 impostor rows are 50 source subjects’ attempts reused across 51 target users — not 510,000 independent impostors | Use user-level bootstrap; do not compute binomial CIs over 10,000 as if independent |
| Validation resolution | **PASS** | 50 genuine attempts → 2 pp FRR resolution; 2,500 impostor attempts | State this limitation |
| Scope of claims | **PASS** | Report correctly limits E1 to matcher-only baseline; no continuous-authentication or FAR/hour claims | Retain this scope statement in the paper |

---

# Part 3 — Model Performance Analysis

## 3.1 Corrected summary table

The EER/AUC values below are macro-averages with 95% user-bootstrap CIs. FAR/FRR are at the validation-frozen threshold. “Balanced accuracy” is `(TPR + TNR) / 2`.

| Model | EER % (95% CI) | ROC-AUC (95% CI) | FAR % | FRR % | Balanced accuracy % | Raw accuracy % |
|---|---:|---:|---:|---:|---:|---:|
| Mahalanobis | 16.77 (14.14–19.38) | 0.8919 (0.8676–0.9142) | 13.87 | 20.29 | 82.92 | 86.01 |
| Euclidean | 16.40 (13.67–19.22) | 0.8898 (0.8632–0.9140) | 13.34 | 20.55 | 83.06 | 86.52 |
| Manhattan | 15.27 (12.24–18.42) | 0.8999 (0.8705–0.9266) | 10.55 | 23.11 | 83.17 | 89.21 |
| 31-bit Hamming | 57.10 (52.27–61.81) | 0.4026 (0.3424–0.4630) | 49.06 | 65.22 | 42.86 | 50.62 |

Per-user test set: **200 genuine + 10,000 impostor**. Always-reject accuracy = **98.04%**. Always-reject balanced accuracy = **50.00%**.

## 3.2 The accuracy column is not usable as reported

This is the most important correction.

Because each user has 10,000 impostors and only 200 genuine attempts, raw accuracy is dominated by the majority class. A classifier that rejects every attempt gets 98.04% accuracy. The reported accuracies of 86.01%, 86.52% and 89.21% are therefore **worse than a trivial reject-all classifier**, even though the models have genuine discriminative signal.

The correct conclusions are:

- **Do not use raw accuracy to argue that the models are accurate.**
- Use **EER and ROC-AUC** as the primary performance measures.
- If an accuracy-like number is required, report **balanced accuracy**: 82.92% Mahalanobis, 83.06% Euclidean, 83.17% Manhattan, 42.86% Hamming.
- Report the **98.04% always-reject baseline** next to any accuracy figure, or remove accuracy entirely.

FAR, FRR, EER and AUC are not distorted by the 1:50 ratio because they are class-conditional or rank-based. This is why the distance models can have AUC ≈ 0.89 while raw accuracy looks unimpressive.

## 3.3 Should Manhattan replace Mahalanobis?

Manhattan has the best point estimates: EER 15.27%, AUC 0.8999, FAR 10.55%, raw accuracy 89.21%. But it also has the **highest FRR** (23.11%). Its advantage is a trade-off, not dominance.

A supplementary paired user bootstrap (2,000 resamples, 95% percentile) gives:

| Comparison: Manhattan − Mahalanobis | Mean difference | 95% CI |
|---|---:|---:|
| EER | −1.49 pp | −2.92 to −0.09 |
| ROC-AUC | +0.0080 | −0.0051 to +0.0207 |
| FAR | −3.32 pp | −4.67 to −2.06 |
| FRR | +2.81 pp | −0.06 to +5.94 |
| Balanced accuracy | +0.25 pp | −1.54 to +2.03 |

Interpretation:

- Manhattan’s EER and FAR improvements are small but borderline credible.
- Its AUC and balanced-accuracy advantages are **not statistically clear**.
- It accepts fewer impostors but rejects more genuine users.
- 36/51 users had lower EER with Manhattan, 42/51 had lower FAR, but only 23/51 had lower FRR.

Therefore:

- **Do not replace Mahalanobis as the primary model based on test results.** That would introduce selection bias.
- Keep Mahalanobis as the pre-registered primary and report Manhattan as a strong secondary baseline.
- If the paper’s operational goal is specifically low FAR, Manhattan can be justified — but the choice must be made on validation or by a pre-registered rule, not because it looks best on test.
- Do not claim Manhattan is “significantly better” overall. The evidence supports a FAR/FRR trade-off, not uniform superiority.

## 3.4 Hamming is a negative result, not a competitive model

The Hamming implementation is correct:

- Hamming distance is a distance: 0 = identical, 31 = completely different.
- Lower distance is correctly treated as a stronger match.
- ROC-AUC uses `-distance`, with genuine as positive.

The below-chance AUC is real, not an orientation bug. Genuine attempts have a **higher** mean Hamming distance (18.89) than impostors (16.98). Flipping the sign would artificially produce AUC ≈ 0.597 and would be mathematically wrong.

The representation is degenerate for a deterministic reason:

- The threshold is the per-feature median of 150 enrolment values.
- The bit rule is `value >= threshold → 1`.
- Therefore at least 75 of 150 bits are 1 for every feature.
- The majority bit is therefore either 1 or an exact tie, and the tie rule maps ties to 1.
- The resulting template is **all ones for every user**.

This means the template is identical across users, carries no user-specific template entropy, and has mean bit agreement of only 0.5024, with all 31 bits “unstable” at the 0.8 level. A 31-bit code with roughly half its bits unstable is far outside a practical BCH correction radius. This representation cannot support E2’s fuzzy extractor.

The Hamming result should be presented as a **negative control / ablation**, not as a candidate authentication model.

## 3.5 Macro-average versus pooled metrics

The reported table is correctly described as a macro-average across 51 users. That is the right estimand for “average user performance.”

Because every user has the same number of genuine and impostor attempts, pooled FAR/FRR/accuracy happen to equal the macro-average values. Pooled AUC and EER differ:

| Model | Macro EER | Pooled EER | Macro AUC | Pooled AUC |
|---|---:|---:|---:|---:|
| Mahalanobis | 16.77% | 18.75% | 0.8919 | 0.8912 |
| Euclidean | 16.40% | 18.34% | 0.8898 | 0.8929 |
| Manhattan | 15.27% | 17.43% | 0.8999 | 0.9030 |
| Hamming | 57.10% | 55.79% | 0.4026 | 0.4129 |

The paper must state that these are **macro-averages**, not pooled-score metrics. A reader who recomputes EER from the pooled 520,200 rows will get different numbers.

---

# Part 4 — Specific Corrections Required

## Before submitting E1 to the paper

1. **Remove or demote raw accuracy.**
    - Add the 98.04% always-reject baseline.
    - Replace it with balanced accuracy, or report accuracy only in an appendix with an explicit warning.
    - Do not use 86–89% accuracy as evidence of good performance.

2. **Relabel the results table.**
    - FAR/FRR are at the **validation-frozen threshold**.
    - EER is a **descriptive test-set summary**, not the deployed operating point.
    - Add the validation EER (Mahalanobis 14.37%, Euclidean 13.81%, Manhattan 11.22%, Hamming 56.33%) so readers can see the threshold-selection context.
    - Explain that FAR ≠ FRR at the frozen threshold, so the FAR/FRR columns are not at the EER point.

3. **Reframe Hamming as a negative finding.**
    - State explicitly that the all-ones template is mathematically forced by the median/`>=`/tie-to-1 rule.
    - Report the 0.5024 mean bit agreement and 31/31 unstable bits.
    - State that the below-chance AUC is correct and must not be sign-flipped.
    - Do not present Hamming as a working authentication model.

4. **Add uncertainty and paired comparisons.**
    - Add 95% user-bootstrap CIs to the paper table.
    - Add the paired Manhattan−Mahalanobis bootstrap for EER/AUC/FAR/FRR.
    - Do not claim a model ranking from overlapping marginal CIs alone.

5. **Clarify macro versus pooled metrics.**
    - State that the table is a macro-average over 51 users.
    - Do not mix pooled EER/AUC with macro EER/AUC.

6. **Clarify impostor reuse and non-independence.**
    - The 510,000 impostor rows are not 510,000 independent impostors; they are 50 source subjects’ attempts reused across target users.
    - Use the user-level bootstrap for aggregate CIs.
    - Do not compute binomial CIs over 10,000 impostor attempts as if they were independent.

7. **State the pre-registration of Mahalanobis.**
    - Mahalanobis was fixed as primary in the configuration before the run.
    - Manhattan is a secondary baseline, not a post-hoc replacement.
    - If the team wants Manhattan as primary for E2, pre-register that choice and justify it on validation, not test.

8. **Report per-user variability and worst users.**
    - Mahalanobis per-user EER ranges from 1.00% to 43.50%, median 16.81%, SD 9.70 pp.
    - A single 16.77% average hides users for whom the system is unusable.
    - Include a per-user appendix table or worst-user analysis.

9. **Clarify “training” versus “enrolment.”**
    - There is no separate training split. The one-class models are fitted on sessions 1–3 (enrolment).
    - State this explicitly to avoid implying an extra training set.

10. **Retain the scope statement.**
    - E1 is a matcher-only baseline.
    - It does not validate the fuzzy extractor, ZKP, ML-KEM, ML-DSA or the complete QPriv-ZTA framework.
    - No continuous-authentication or false-accepts-per-hour claim follows from the fixed-password CMU data.

11. **Document the Hamming integer cutoff.**
    - The interpolated Hamming threshold is non-integer; acceptance `distance <= t` effectively uses the floor.
    - Report the integer cutoff or the discrete threshold rule.

12. **Address ridge sensitivity.**
    - The `1e-3` relative ridge was fixed a priori, which is acceptable, but no sensitivity sweep was reported.
    - Add a short sensitivity analysis or state it as a limitation.

## Before proceeding to E2

13. **Redesign the 31-bit quantizer.**
    - Do not use the current all-ones template.
    - Explore a threshold rule that does not force 50% ones, an odd-sized reference subset, a different bit encoding, or within-user robust thresholds.
    - Re-evaluate bit stability on validation before applying BCH.

14. **Add a degeneracy guard/diagnostic.**
    - Warn or fail if the template is all-ones, all-zeros, identical across users, or if mean bit agreement is near 0.5.
    - This prevents a silently degenerate representation from entering E2.

15. **Rerun only the quantization analysis on the same frozen split.**
    - Fit the new quantizer on enrolment only.
    - Select any parameters on validation only.
    - Freeze before test.
    - Report bit-error rate, Hamming EER/AUC and template stability alongside the reconstruction results.

---

# Part 5 — Decision: Repeat or Proceed?

**Decision: Partial rerun required — quantization branch only. No repetition of the Mahalanobis/Euclidean/Manhattan experiment.**

More precisely:

- **No complete E1 rerun is required.** The distance-model predictions, splits, thresholds and FAR/FRR/EER/AUC are valid.
- **Recalculate derived metrics from existing outputs.** Balanced accuracy, CIs, paired comparisons and corrected table labels can all be produced from the existing `E1_scores.csv` and `E1_user_metrics.csv`.
- **Do not proceed to E2 with the current Hamming representation.** The all-ones template is degenerate and has no user-specific template entropy. A new quantizer must be designed, validated on session 4, frozen, and re-evaluated on sessions 5–8 before E2.
- **Preserve the Hamming negative result.** It is scientifically useful and should be reported honestly; it is not a failure to hide.

Recommended next steps:

1. Recompute balanced accuracy and add the 98.04% baseline.
2. Add 95% CIs and the paired Manhattan−Mahalanobis bootstrap to the paper.
3. Rewrite the results table with explicit operating-point labels.
4. Rewrite the Hamming section as a negative finding and add the degeneracy diagnostic.
5. Redesign the quantizer and rerun only the quantization analysis on the frozen split.
6. Freeze the revised representation and then begin E2.

The defensible paper claim is:

> “On the CMU fixed-password benchmark, the distance-based matchers achieved test EER of approximately 15–17% and ROC-AUC of approximately 0.89–0.90 under a strict temporal split. The first-pass 31-bit median quantizer was degenerate and is reported as a negative result; it requires revision before fuzzy reconstruction.”

That claim is supported. A claim of “86–89% accuracy” is not, because it is below the trivial baseline.

---

# Part 6 — Additional Data Required

For this audit, **no additional data are required**. The repository contains enough evidence to verify the split, threshold isolation, raw scores, per-user metrics, confusion counts, Hamming implementation and statistical summaries.

The table alone would have been insufficient. Without the code and raw scores, the following would have been **INSUFFICIENT EVIDENCE**: leakage, threshold isolation, Hamming orientation, label polarity, macro-averaging and confusion counts.

For external reproducibility and the paper’s artifact statement, archive:

- source code at run commit `96dac8c`
- `configs/config.yaml`
- `configs/split_manifest.csv`
- dataset hash and official CMU citation
- `results/raw/E1_scores.csv` (about 132 MB; use a repository/Zenodo archive if needed)
- `results/processed/E1_user_metrics.csv`
- `results/processed/E1_aggregate_metrics.csv`
- `results/E1_summary.json`
- environment report and `requirements.txt`
- the audit scripts for balanced accuracy and paired bootstrap

Do **not** publish `configs/subject_pseudonym_map.csv` or raw keystroke traces. The raw score file contains derived distances only, which is appropriate.

For stronger external validity, a second dataset or held-out cohort would be useful, but it is not required to validate the current E1 baseline. The immediate requirement is the corrected reporting and the quantizer redesign before E2.

---

# Summary for the research team

| Question | Answer |
|---|---|
| Are the distance-model results reproducible? | **Yes.** The four rows reproduce from the raw scores and per-user metrics. |
| Is the split/threshold isolation sound? | **Yes.** Enrolment, validation and test are temporally disjoint; test is scored after threshold freeze. |
| Are FAR/FRR/EER/AUC correct? | **Yes**, with the caveat that test EER is descriptive and not the deployed threshold. |
| Is accuracy a valid headline metric? | **No.** 86.01–89.21% is below the 98.04% always-reject baseline. Use balanced accuracy or EER/AUC. |
| Is the 31-bit Hamming model viable? | **No.** The template is all ones for every user; AUC is below chance; the representation is degenerate. |
| Should Manhattan replace Mahalanobis? | **Not based on test results.** The advantage is a small, uncertain FAR/FRR trade-off. Keep Mahalanobis as pre-registered primary. |
| Is a complete rerun required? | **No.** Recompute derived metrics and correct the reporting; redesign the quantizer before E2. |
| Can E1 be reported? | **Yes, after the corrections in Part 4**, with Hamming reported as a negative finding. |

**Bottom line:** E1 provides a defensible matcher-only baseline: test EER ≈ 15–17%, ROC-AUC ≈ 0.89–0.90, with substantial per-user variability. It does **not** support a claim of 86–89% accuracy as good performance, and it does **not** support proceeding to E2 with the current all-ones 31-bit template. Correct the reporting, preserve the negative result, redesign the quantizer, and then proceed.
