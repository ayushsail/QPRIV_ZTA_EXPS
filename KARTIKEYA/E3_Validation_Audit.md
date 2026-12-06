# QPriv-ZTA — Experiment E3 Validation and Technical Audit

**Independent technical review of the entropy-estimation experiment**

| Document control | |
|---|---|
| Paper | QPriv-ZTA: A Privacy-Preserving Behavioral Biometric Continuous Authentication Framework for Zero Trust Architectures Using Post-Quantum Key Establishment |
| Experiment audited | E3 — Entropy Estimation |
| Run ID | `E3_20261204T134218Z_6158b7` |
| Base code commit at run | `30d18f33e3b06e5f0e37b767ef79e19c7b6c89af` |
| Config SHA-256 | `796280684392afe0d88bba40dd9cd0697ccbd227619f165b81e1ce8351e1ffbc` |
| Dataset | CMU Keystroke Dynamics Benchmark (`DSL-StrongPasswordData.csv`) |
| Dataset MD5 | `470235f96568f28f9ea0da62234ec857` |
| Dataset SHA-256 | `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33` |
| Split | Enrolment 1–3, validation 4, test 5–8; 51 users; 7,650 / 2,550 / 10,200 rows |
| Representation | Frozen E1 31-bit quantizer: enrolment median, `>=`, majority tie to 1 |
| Test sample | 10,200 fresh attempts (51 users × 200); 51 enrolled templates |
| Test suite | **165 passed** in the run; **54 E3 tests** across the four required files |
| Audit date | 4 December 2026 |
| Overall verdict | **Valid and reproducible measurement; the negative entropy finding is supported. No E3 rerun is required. E4 must not start with this frozen representation.** |

> **Scope.** E3 measures the entropy of the frozen E1 31-bit representation only. It does not validate the complete QPriv-ZTA framework, ZKP, ML-KEM, ML-DSA, continuous free-text authentication or false-accepts-per-hour. The CMU dataset contains fixed-password attempts, not continuous free-text sessions. All entropy values below are empirical estimates for this dataset and representation, not universal properties of keystroke biometrics.

<div class="page-break"></div>

## Contents

1. Audit basis
2. Part 1 — Overall E3 validation
3. Part 2 — Detailed verification table
4. Part 3 — Measurement and security analysis
5. Part 4 — Specific corrections required
6. Part 5 — Decision: repeat or proceed?
7. Part 6 — Additional data required
8. Summary for the research team

<div class="page-break"></div>

# Audit basis

This audit inspected the actual E3 repository and regenerated the reported values from the exported artifacts, not only from the final narrative. Evidence inspected:

- Run ID `E3_20261204T134218Z_6158b7`, config SHA-256 `796280684392afe0d88bba40dd9cd0697ccbd227619f165b81e1ce8351e1ffbc`, base commit `30d18f3`
- `configs/config_e3.yaml`, merged with the frozen `configs/config.yaml`
- `src/entropy/marginal_entropy.py`, `joint_entropy.py`, `dependence.py`, `guessing_model.py`, `side_information.py`, `pipeline.py`
- `src/experiments/run_e3.py`, `e3_plots.py`, `e3_report.py`
- `results/raw/E3_bit_distributions.csv` — 4,743 rows
- `results/raw/E3_guessing_scores.csv` — 51,204 row-level records (51,000 attempt-level and 204 template-level rows)
- `results/raw/E3_bit_correlation_matrix.csv` and `E3_feature_correlation_matrix.csv` — 992 rows each
- `results/processed/E3_per_bit_entropy.csv` — 124 rows
- `results/processed/E3_user_entropy.csv` — 153 rows
- `results/processed/E3_joint_entropy.csv` — 28 rows
- `results/processed/E3_conditional_entropy.csv` — 832 rows
- `results/processed/E3_guessing_summary.csv` — 495 rows
- `results/processed/E3_aggregate_metrics.csv` — 153 rows
- `results/processed/E3_session_stability.csv` — 408 rows; `E3_session_summary.csv` — 40 rows
- `results/E3_summary.json`, `results/E3_report.md`
- All six E3 figures, `logs/E3_execution.log`, `logs/E3_tests.log`, environment and timing records
- Dataset hashes, split manifest, subject pseudonym map and the 36 frozen E1/E2 output files

The audit recomputed pooled and per-user rates, marginal entropies, joint plug-in counts, template degeneracy, correlation summaries, session agreement, guessing success counts, bootstrap intervals, leakage flags and export schemas. No predictions, thresholds, labels or measured values were changed. Repeated executions of the frozen configuration produced byte-identical headline processed tables; their reported CSV SHA-256 values match across reruns.

---

# Part 1 — Overall E3 validation

**Verdict: valid, reproducible and correctly negative. E3 does what it claims: it measures the frozen representation and shows that it does not carry a cryptographic amount of behavioural entropy. The implementation, leakage controls, bootstrap unit and exports are sound. The report's conclusion that the representation is unsuitable as a standalone secret is supported by the measured values.**

The experimental discipline is sound:

- The official CMU dataset is intact: 51 users, 8 sessions, 50 repetitions, 31 timing features, 20,400 rows; MD5 and SHA-256 match.
- The split is the frozen temporal split: sessions 1–3 enrolment, session 4 validation, sessions 5–8 test.
- The E1 quantizer is reused exactly: per-feature enrolment median, `value >= threshold` → 1, bitwise-majority template with an exact tie → 1.
- Thresholds and templates are fitted on enrolment only. No threshold is refitted on validation or test.
- Estimators, budgets, smoothing, scenarios and bootstrap settings are frozen in `config_e3.yaml` before execution. There is no validation or test sweep and no model selection on test.
- The baseline S0 attacker is fitted on the other 50 users' enrolment data only. S1 and S3 add target-derived non-test inputs (public thresholds and the enrolled template, respectively), and every model uses the target's test attempts only for scoring. The run records `target_test_attempts_used_in_fit = 0` for all 459 per-user records.
- Candidate generation is exact for the independent-bit and Chow-Liu models: subset enumeration for independent bits and A* with an admissible upper bound for trees. The 10,000-candidate budget completes in the full run.
- The export contains no raw timing traces and no 31-bit bit-strings. It contains derived probabilities, ranks, success flags and confidence values.
- Confidence intervals are percentile bootstrap intervals over users, not attempts; the joint-word interval is explicitly conditional on observed support.
- E1 and E2 outputs are unchanged: 36 frozen files checked, zero changed files; dataset hash unchanged before and after.

The experiment also confirms the E1/E2 warning in the clearest possible way:

1. **The frozen template is constant for every user.** All 51 enrolled templates are 31/31 ones. There is exactly one distinct template word, so the template plug-in joint Shannon entropy and joint min-entropy are both 0.000 bits on the observed support. This is template degeneracy, not a user-specific secret.
2. **The held-out bits are mostly zeros, not ones.** Pooled test P(1) ranges from 0.146 to 0.660. The all-ones template is therefore anti-correlated with fresh attempts. Agreement with the template is about 0.38–0.40, which is simply the mean P(1) of the held-out bits; the all-ones template adds no information beyond the marginal.
3. **The per-bit marginal min-entropies are small.** The mean user-level marginal min-entropy is 0.4675 bits/bit; the descriptive sum is 14.493 bits. The sum is not joint entropy.
4. **The joint estimates are sample-limited.** A user has only 200 test attempts, so the per-user plug-in joint Shannon value cannot exceed log2(200) = 7.644 bits; it measures 7.609 bits. The pooled 10,200 attempts give 13.231 bits against a log2(10,200) = 13.316-bit ceiling. These are sample ceilings, not source entropy.
5. **Dependence is substantial.** The 31 raw timing features contain ten exact linear identities `DD = H + UD`, the raw feature matrix has numerical rank 21, and several bit pairs have within-user correlations above 0.95. Joint entropy must be below the sum of marginals.
6. **Exact-word guessing is non-zero.** The baseline S0 attacker, using only other users' enrolment data, recovers 437 of 10,200 fresh test words (4.28%) within 10,000 candidates, and 116 (1.14%) within 1,000.
7. **Per-user heterogeneity exists but does not rescue the population claim.** At budget 1,000 the S0 attacker recovers zero words for 21 of 51 users, yet at least 10% of attempts for one user. A secret must hold for every user, not only the easiest ones.
8. **Side information does not improve this particular attacker at the larger budgets.** At 1,000 and 10,000 candidates, S1, S2 and S3 produce equal or lower mean success than S0 in the fitted models; the budget-10 S1 count is 5 versus 3 successes and is not a meaningful improvement. Those are measured sensitivities, not proof that the side information is harmless in every deployment.

**What E3 does not establish.** E3 does not prove a formal entropy lower bound, does not show that the representation has 31 bits of entropy, does not show that a 256-bit hash creates 256 bits of behavioural entropy, does not validate E1's authentication accuracy, and does not generalise to free-text or other keystroke datasets. The plug-in joint estimates are not lower bounds. The guessing bounds are point-estimate upper bounds, not confidence bounds.

---

# Part 2 — Detailed verification table

| Validation criterion | Status | Evidence / issue identified | Required action |
|---|---|---|---|
| Dataset identity and hashes | **PASS** | MD5 `470235f96568f28f9ea0da62234ec857`; SHA-256 `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33`; 20,400 rows; 51 users; 8 sessions; 31 features | Cite the official CMU dataset and hashes |
| Temporal split 1–3 / 4 / 5–8 | **PASS** | 7,650 enrolment, 2,550 validation, 10,200 test; 150/50/200 per user; observed sessions match the frozen mapping | None |
| Quantizer fitted on enrolment only | **PASS** | `build_representation()` fits thresholds and templates from enrolment rows; `transform` never refits | None |
| Frozen E1 quantizer reused | **PASS** | `median_ge_tie1`: median, `>=`, majority tie → 1; all 51 templates are 31/31 ones | Report the degeneracy as a finding, not as a design success |
| No validation/test threshold tuning | **PASS** | Config frozen before execution; no quantizer or estimator sweep; validation is measured but not used for selection | Preserve the frozen config |
| No target-test leakage into fitting | **PASS** | 459 per-user records; maximum `target_test_attempts_used_in_fit = 0`; code path uses other users' enrolment only | Keep the leakage assertion in the runner and tests |
| Auxiliary corpus excludes target | **PASS** | `auxiliary_corpus()` selects `user != target_user`, stacks enrolment bits/raw/templates, and asserts the target is absent | None |
| S1 threat-model separation | **PASS with note** | S1 uses the target's public thresholds (derived from target enrolment, not test) to re-quantize auxiliary raw timings; it is explicitly a sensitivity, not baseline | Do not present S1 as a baseline capability |
| S2 threat-model separation | **PASS with note** | S2 uses the declared H/DD/UD feature schema and shrinks per-bit probabilities; this is public metadata and an estimator variant, not a new secret | Describe S2 as a modelling sensitivity, not proof that schema knowledge is harmless |
| S3 threat-model separation | **PASS with note** | S3 exposes the server-stored enrolled template; it is a sensitivity outside the baseline and is skipped for template targets because it would be circular | Keep S3 out of baseline claims; reserve helper-data questions for E4 |
| Candidate generation exactness | **PASS** | Independent-bit subset enumeration and tree A* with an admissible remaining-score bound; tests compare top candidates to brute force; 10,000 candidates complete | Retain the brute-force tests |
| Marginal entropy estimator | **PASS** | `H_min = -log2(max(p, 1-p))`; Wilson intervals for P(1); per-bit values recomputed from raw counts | None |
| Joint entropy estimator | **PASS with note** | Plug-in Shannon, Miller-Madow, Chao-Shen, plug-in min-entropy, distinct words and coverage are reported; values are sample-limited | Do not describe plug-in values as lower bounds |
| Bootstrap unit | **PASS** | Percentile bootstrap over users; 2,000 resamples; 95% confidence; seed 20241202 | State the unit explicitly in the paper |
| Joint bootstrap support | **PASS with note** | Joint interval is conditional on observed word support and excludes unseen words | Carry the caveat into the paper |
| Correlation and mutual information | **PASS** | Pearson bit correlation, Fisher averaging across users, pairwise mutual information, Chow-Liu tree and Spearman feature correlation | Report dependence, not only means |
| Linear identities and rank | **PASS** | Ten exact `DD = H + UD` identities; maximum residual 0.000000; raw and user-centred feature rank 21; condition number 1.74e16 | State that the feature space is rank-deficient |
| Session stability | **PASS with note** | Test agreement 0.384–0.398, Hamming 18.66–19.11; spread across sessions is small but the level only tracks the marginal P(1) | Report the level, not only the spread |
| Guessing budgets and attempts | **PASS** | Budgets 10, 100, 1,000, 10,000; 51,204 raw rows; exact-match success, rank, confidence and per-user results recorded | Keep the raw score export |
| Guessing-bound interpretation | **PARTIAL** | `log2(budget / pooled success)` is a plug-in upper bound, not a confidence bound; the observed success rate has sampling error | Label it a point-estimate upper bound |
| Per-user reconciliation | **PASS** | 51 users × 200 test attempts = 10,200; 51 templates; per-user counts and pooled counts reconcile exactly | None |
| Template degeneracy | **FAIL (expected negative finding)** | One distinct template word; all 51 are 31/31 ones; template plug-in Shannon and min-entropy are 0.000 bits on observed support | Report as a failed representation, not a biometric template |
| Entropy sufficient for a secret | **FAIL (expected negative finding)** | Mean marginal 0.4675 bits/bit; per-user joint 7.609 bits at a 7.644-bit sample ceiling; no formal lower bound; dependence and rank reduce the effective space | Do not claim a cryptographic secret |
| Side-information separation | **PASS with note** | S0 baseline; S1/S2/S3 marked non-baseline; deltas at 1,000 and 10,000 are negative in these models | Do not generalise negative deltas to all deployments |
| Export privacy | **PASS** | No raw timing traces, no full bit-strings, no template words; only pseudonymous IDs, derived probabilities, ranks and flags | Maintain the export schema |
| E1/E2 output integrity | **PASS** | 36 frozen files checked, zero changed; E3 did not overwrite E1/E2 results | None |
| Test suite | **PASS with caveat** | 165 passed, 0 failed; 54 E3 tests; tests validate implementation and invariants, not statistical adequacy | State the distinction in the paper |
| Runtime and performance | **PASS** | Full run 119.79 s; Stage 6 (guessing) about 86 s; exact 10,000-candidate generation completes | None |
| Reproducibility metadata | **PARTIAL** | The six headline processed tables were byte-identical across reruns, but E3 code/config/tests were uncommitted at run time | Commit and tag the E3 implementation |
| Statistical independence | **PARTIAL** | Attempts are clustered within sessions; the bootstrap resamples users but not sessions | Use a session-clustered bootstrap for inferential claims |
| External validity | **INSUFFICIENT EVIDENCE** | One fixed-password dataset; no free-text or cross-dataset validation | Limit claims to the CMU benchmark |
| Cryptographic interpretation | **PASS with caveat** | Report correctly states that a 256-bit hash cannot create behavioural entropy | Keep the caveat in the paper |

---

# Part 3 — Measurement and security analysis

## 3.1 Corrected E3 result table

All intervals are 95% percentile bootstrap intervals over users (2,000 resamples, seed 20241202), unless a row is explicitly a pooled or support-conditional quantity. Pooled counts are not intervals.

| Quantity | Measured | 95% interval | Note |
|---|---:|---:|---|
| Users | 51 | — | Fixed-password CMU benchmark |
| Features / bits | 31 | — | Frozen E1 representation |
| Test attempts | 10,200 | — | 200 per user |
| Mean per-bit marginal min-entropy | 0.4675 bits/bit | 0.4440–0.4915 | Mean over bits, then users |
| Descriptive sum of marginal min-entropies | 14.493 bits | 13.765–15.238 | **Not** joint min-entropy |
| Sum of marginal Shannon entropies | 23.654 bits | 22.976–24.289 | Valid **upper** bound on joint Shannon entropy |
| Per-user plug-in joint Shannon | 7.609 bits | 7.595–7.621 | Sample ceiling log2(200) = 7.644 |
| Per-user plug-in joint min-entropy | 6.632 bits | 6.442–6.820 | Observed-word estimate, not a lower bound |
| Pooled plug-in joint Shannon (test) | 13.231 bits | — | 9,822 distinct words in 10,200 attempts |
| Pooled plug-in joint min-entropy (test) | 9.509 bits | — | Sample-limited |
| Template distinct words | 1 | — | All 51 templates are all-ones |
| Template plug-in joint Shannon | 0.000 bits | — | Observed-support degeneracy |
| S0 attempt success at 1,000 | 1.137% | 0.677–1.745% | 116 / 10,200 |
| S0 attempt success at 10,000 | 4.284% | 3.098–5.677% | 437 / 10,200 |
| S0 template success at 10 | 100.000% | 100–100% | Rank 1 because of degeneracy |

## 3.2 Per-bit marginal entropy

For a binary bit with empirical P(bit=1)=p, marginal min-entropy is `-log2(max(p, 1-p))`. The pooled value weights every test attempt equally; the mean user value weights every user equally. They are different populations and must not be mixed.

| Statistic | Value |
|---|---:|
| Bits measured | 31 |
| Mean user marginal min-entropy | 0.4675 bits/bit |
| 95% user-bootstrap CI | 0.4440–0.4915 |
| Minimum bit mean | 0.2360 (`UD.e.five`, bit 11) |
| Maximum bit mean | 0.5996 (`DD.o.a`, bit 19) |
| Bits with mean < 0.5 bits | 16 / 31 |
| Bit-user cases with H_min < 0.1 bits | 104 / 1,581 |
| Pooled test H_min range | 0.2280–0.9494 |
| Descriptive sum of 31 marginal H_min | 14.493 bits |
| Sum of 31 marginal Shannon entropies | 23.654 bits (upper bound) |

Weakest and strongest bits by mean user marginal min-entropy:

| Bit | Feature | Mean user H_min | Pooled P(1) | Pooled H_min |
|---:|---|---:|---:|---:|
| 11 | `UD.e.five` | 0.2360 | 0.1462 | 0.2280 |
| 10 | `DD.e.five` | 0.2387 | 0.1494 | 0.2335 |
| 14 | `UD.five.Shift.r` | 0.3534 | 0.2114 | 0.3426 |
| 1 | `DD.period.t` | 0.3595 | 0.2209 | 0.3601 |
| 26 | `UD.n.l` | 0.3621 | 0.2104 | 0.3408 |
| 13 | `DD.five.Shift.r` | 0.3628 | 0.2172 | 0.3532 |
| 19 | `DD.o.a` | 0.5996 | 0.4237 | 0.7952 |
| 15 | `H.Shift.r` | 0.5757 | 0.6003 | 0.7363 |
| 12 | `H.five` | 0.5745 | 0.5428 | 0.8814 |
| 21 | `H.a` | 0.5569 | 0.5800 | 0.7859 |
| 18 | `H.o` | 0.5533 | 0.6059 | 0.7229 |

The table is descriptive. The 14.493-bit sum is **not** a joint entropy, and the 23.654-bit sum is an upper bound, not an estimate of the joint value.

## 3.3 Joint entropy and estimator limits

The 31-bit word space contains `2^31` values. A user contributes only 200 test attempts, so a per-user plug-in joint entropy cannot exceed log2(200) = 7.644 bits. The pooled 10,200 attempts cannot exceed log2(10,200) = 13.316 bits. These ceilings are properties of the sample, not of the source.

| Pooled split | n | Distinct | Coverage | Plug-in H | Miller-Madow | Chao-Shen | Plug-in H_min | ΣH marginal (upper bound) | ΣH_min marginal (descriptive) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Enrolment | 7,650 | 7,633 | 0.0043 | 12.897 | 12.901 | 12.901 | 11.316 | 30.999 | 30.790 |
| Validation | 2,550 | 2,542 | 0.0063 | 11.310 | 11.316 | 11.316 | 10.316 | 29.211 | 21.968 |
| Test | 10,200 | 9,822 | 0.0646 | 13.231 | 13.316 | 13.316 | 9.509 | 27.468 | 18.524 |
| Enrolled templates | 51 | 1 | 1.0000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 |

Per-user test metrics:

| Metric | Mean | 95% user-bootstrap CI |
|---|---:|---:|
| Distinct words per user | 196.882 | 195.784–197.863 |
| Coverage | 0.02794 | 0.01971–0.03686 |
| Plug-in joint Shannon | 7.609 | 7.595–7.621 |
| Miller-Madow joint Shannon | 7.644 | 7.644–7.644 |
| Chao-Shen joint Shannon | 7.644 | 7.644–7.644 |
| Plug-in joint min-entropy | 6.632 | 6.442–6.820 |
| Σ marginal Shannon (upper bound) | 23.654 | 22.976–24.289 |
| Σ marginal min-entropy (descriptive) | 14.493 | 13.765–15.238 |

**Estimator limits.** The plug-in joint value is dominated by the number of distinct observed words. The per-user Miller-Madow and Chao-Shen estimates saturate at the log2(200) ceiling; their agreement at 7.644 is not independent evidence of 7.644 bits of source entropy. The pooled plug-in value is similarly close to its log2(10,200) ceiling. The sum of marginal Shannon entropies is a valid upper bound on joint Shannon entropy. The sum of marginal min-entropies is a descriptive per-bit total and is **not** a joint min-entropy. No estimator in E3 establishes a lower bound for a 2^31-valued source.

## 3.4 Correlation and dependence

| Diagnostic | Value |
|---|---:|
| Mean absolute within-user bit correlation (Pearson) | 0.0756 |
| Maximum absolute within-user bit correlation | 0.9908 |
| Within-user bit pairs, absolute r ≥ 0.95 | 3 / 465 |
| Mean absolute pooled bit correlation | 0.0889 |
| Maximum absolute pooled bit correlation | 0.8829 |
| Mean pairwise mutual information | 0.0216 bits |
| Maximum pairwise mutual information | 0.4870 bits |
| Sum of pairwise mutual information | 10.029 bits |
| Sum of pooled marginal Shannon entropies | 27.468 bits |
| Mean absolute within-user feature correlation (Spearman) | 0.1255 |
| Maximum absolute within-user feature correlation | 0.9638 |
| Within-user feature pairs, absolute r ≥ 0.95 | 1 / 465 |
| Exact linear identities `DD = H + UD` | 10 |
| Maximum absolute DD − H − UD residual | 0.000000 |
| Numerical rank, raw 31-feature matrix | 21 |
| Numerical rank, user-centred feature matrix | 21 |
| Condition number, user-centred feature matrix | 1.7377e16 |

Strongest mean within-user bit pairs:

| Bit i | Bit j | Feature i | Feature j | Pearson r | Mutual information |
|---:|---:|---|---|---:|---:|
| 13 | 14 | `DD.five.Shift.r` | `UD.five.Shift.r` | 0.991 | 0.487 |
| 16 | 17 | `DD.Shift.r.o` | `UD.Shift.r.o` | 0.921 | 0.436 |
| 1 | 2 | `DD.period.t` | `UD.period.t` | 0.843 | 0.429 |
| 10 | 11 | `DD.e.five` | `UD.e.five` | 0.976 | 0.407 |
| 28 | 29 | `DD.l.Return` | `UD.l.Return` | 0.968 | 0.387 |

The ten exact linear identities are a property of the DSL timing definitions (`DD = H + UD`), not behavioural dependence discovered by E3. They force the raw 31-dimensional feature vector to have numerical rank 21. The pairwise mutual-information sum is also not a joint entropy: dependencies can overlap, and the sum counts only pairs.

## 3.5 Session stability

| Test session | Mean bit agreement with template | 95% CI | Mean Hamming to template | 95% CI | Mean P(1) |
|---:|---:|---:|---:|---:|---:|
| 5 | 0.3956 | 0.3712–0.4187 | 18.735 | 18.020–19.493 | 0.3956 |
| 6 | 0.3980 | 0.3726–0.4219 | 18.662 | 17.921–19.450 | 0.3980 |
| 7 | 0.3837 | 0.3573–0.4102 | 19.106 | 18.285–19.924 | 0.3837 |
| 8 | 0.3851 | 0.3535–0.4159 | 19.062 | 18.107–20.042 | 0.3851 |

Across sessions the user-averaged agreement changes by 0.0143 and the Hamming distance by 0.444. The spread is small; the level is the problem. Agreement is 0.384–0.398, which is simply the mean P(1) of the held-out bits, so the all-ones template adds no information beyond the marginal. The distance is far from zero because the enrolled template is all ones while held-out attempts are mostly zeros. The template is stable but not discriminative.

Temporal repeat diagnostics on test:

| Diagnostic | Measured | 95% CI |
|---|---:|---:|
| Consecutive exact-word match rate | 0.108% | 0.039–0.187% |
| Copy-previous-attempt bit accuracy | 71.44% | 70.30–72.61% |
| Mean consecutive Hamming distance | 8.853 bits | 8.491–9.207 |

Bit-level persistence is non-trivial, but exact-word persistence is about one attempt in a thousand. Temporal dependence does not turn the representation into a stable exact secret.

## 3.6 Practical guessing results

The attacker fits a candidate-ranking model on the other 50 users' enrolment data and never on the target user's test attempts. Budgets are experimental settings, not claimed security levels. `success` means exact recovery of the full 31-bit word. The guessing bound is `log2(budget / pooled success)` and is a point-estimate **upper bound**, not an entropy estimate and not a confidence bound.

Fresh test attempts:

| Scenario | Budget | Successes / attempts | Pooled success | Mean user success [95% CI] | Word found rate | Top-1 rate | Mean rank if found | Point upper bound |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Uniform random | 10 | 0 / 10,200 | 0.00% | 0.00% [0.00, 0.00] | 0.00% | 0.00% | n/a | n/a |
| Uniform random | 100 | 0 / 10,200 | 0.00% | 0.00% [0.00, 0.00] | 0.00% | 0.00% | n/a | n/a |
| Uniform random | 1,000 | 0 / 10,200 | 0.00% | 0.00% [0.00, 0.00] | 0.00% | 0.00% | n/a | n/a |
| Uniform random | 10,000 | 0 / 10,200 | 0.00% | 0.00% [0.00, 0.00] | 0.00% | 0.00% | n/a | n/a |
| S0 baseline | 10 | 3 / 10,200 | 0.029% | 0.029% [0.000, 0.069] | 4.28% | 0.01% | 4,015.0 | 15.05 bits |
| S0 baseline | 100 | 27 / 10,200 | 0.265% | 0.265% [0.108, 0.529] | 4.28% | 0.01% | 4,015.0 | 15.21 bits |
| S0 baseline | 1,000 | 116 / 10,200 | 1.137% | 1.137% [0.677, 1.745] | 4.28% | 0.01% | 4,015.0 | 16.42 bits |
| S0 baseline | 10,000 | 437 / 10,200 | 4.284% | 4.284% [3.098, 5.677] | 4.28% | 0.01% | 4,015.0 | 17.83 bits |
| S1 public thresholds | 10 | 5 / 10,200 | 0.049% | 0.049% [0.000, 0.137] | 1.66% | 0.03% | 4,402.1 | 14.32 bits |
| S1 public thresholds | 100 | 21 / 10,200 | 0.206% | 0.206% [0.029, 0.500] | 1.66% | 0.03% | 4,402.1 | 15.57 bits |
| S1 public thresholds | 1,000 | 69 / 10,200 | 0.676% | 0.676% [0.128, 1.540] | 1.66% | 0.03% | 4,402.1 | 17.17 bits |
| S1 public thresholds | 10,000 | 169 / 10,200 | 1.657% | 1.657% [0.431, 3.392] | 1.66% | 0.03% | 4,402.1 | 19.20 bits |
| S2 feature schema | 10 | 2 / 10,200 | 0.020% | 0.020% [0.000, 0.049] | 0.12% | 0.01% | 2,124.4 | 15.64 bits |
| S2 feature schema | 100 | 2 / 10,200 | 0.020% | 0.020% [0.000, 0.049] | 0.12% | 0.01% | 2,124.4 | 18.96 bits |
| S2 feature schema | 1,000 | 6 / 10,200 | 0.059% | 0.059% [0.010, 0.128] | 0.12% | 0.01% | 2,124.4 | 20.70 bits |
| S2 feature schema | 10,000 | 12 / 10,200 | 0.118% | 0.118% [0.029, 0.235] | 0.12% | 0.01% | 2,124.4 | 23.02 bits |
| S3 exposed template | 10 | 2 / 10,200 | 0.020% | 0.020% [0.000, 0.049] | 0.10% | 0.01% | 2,010.8 | 15.64 bits |
| S3 exposed template | 100 | 4 / 10,200 | 0.039% | 0.039% [0.000, 0.108] | 0.10% | 0.01% | 2,010.8 | 17.96 bits |
| S3 exposed template | 1,000 | 8 / 10,200 | 0.078% | 0.078% [0.010, 0.167] | 0.10% | 0.01% | 2,010.8 | 20.28 bits |
| S3 exposed template | 10,000 | 10 / 10,200 | 0.098% | 0.098% [0.010, 0.206] | 0.10% | 0.01% | 2,010.8 | 23.28 bits |

Enrolled templates:

| Scenario | Budget | Successes / attempts | Pooled success | Mean user success [95% CI] | Word found rate | Top-1 rate | Mean rank if found | Point upper bound |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Uniform random | 10 | 0 / 51 | 0.00% | 0.00% [0.00, 0.00] | 0.00% | 0.00% | n/a | n/a |
| Uniform random | 100 | 0 / 51 | 0.00% | 0.00% [0.00, 0.00] | 0.00% | 0.00% | n/a | n/a |
| Uniform random | 1,000 | 0 / 51 | 0.00% | 0.00% [0.00, 0.00] | 0.00% | 0.00% | n/a | n/a |
| Uniform random | 10,000 | 0 / 51 | 0.00% | 0.00% [0.00, 0.00] | 0.00% | 0.00% | n/a | n/a |
| S0 baseline | 10 | 51 / 51 | 100.00% | 100.00% [100.00, 100.00] | 100.00% | 100.00% | 1.0 | 3.32 bits |
| S0 baseline | 100 | 51 / 51 | 100.00% | 100.00% [100.00, 100.00] | 100.00% | 100.00% | 1.0 | 6.64 bits |
| S0 baseline | 1,000 | 51 / 51 | 100.00% | 100.00% [100.00, 100.00] | 100.00% | 100.00% | 1.0 | 9.97 bits |
| S0 baseline | 10,000 | 51 / 51 | 100.00% | 100.00% [100.00, 100.00] | 100.00% | 100.00% | 1.0 | 13.29 bits |
| S1 public thresholds | 10 | 0 / 51 | 0.00% | 0.00% [0.00, 0.00] | 5.88% | 0.00% | 176.3 | n/a |
| S1 public thresholds | 100 | 2 / 51 | 3.92% | 3.92% [0.00, 9.80] | 5.88% | 0.00% | 176.3 | 11.32 bits |
| S1 public thresholds | 1,000 | 3 / 51 | 5.88% | 5.88% [0.00, 13.73] | 5.88% | 0.00% | 176.3 | 14.05 bits |
| S1 public thresholds | 10,000 | 3 / 51 | 5.88% | 5.88% [0.00, 13.73] | 5.88% | 0.00% | 176.3 | 17.38 bits |
| S2 feature schema | 10 | 51 / 51 | 100.00% | 100.00% [100.00, 100.00] | 100.00% | 100.00% | 1.0 | 3.32 bits |
| S2 feature schema | 100 | 51 / 51 | 100.00% | 100.00% [100.00, 100.00] | 100.00% | 100.00% | 1.0 | 6.64 bits |
| S2 feature schema | 1,000 | 51 / 51 | 100.00% | 100.00% [100.00, 100.00] | 100.00% | 100.00% | 1.0 | 9.97 bits |
| S2 feature schema | 10,000 | 51 / 51 | 100.00% | 100.00% [100.00, 100.00] | 100.00% | 100.00% | 1.0 | 13.29 bits |

The template result is the clearest failure mode. Baseline S0 recovers the enrolled template at rank 1 for 100% of users because every user's template is the same all-ones word. That is template degeneracy, not a successful impersonation of a distinctive biometric secret. The fresh-attempt result is the relevant one for authentication.

The point upper bounds in the last column are not evidence that the representation has 15–23 bits of entropy. They are weak upper bounds implied by a finite-budget attack; the true entropy can be, and the other measurements suggest it is, much lower.

## 3.7 Side-information comparison

S0 is the baseline threat model: auxiliary users' enrolment data plus the public algorithm and feature schema, with no target-specific value. S1 adds the target's public quantizer thresholds and re-quantizes auxiliary raw timings. S2 adds the declared H/DD/UD feature schema and shrinks per-bit probabilities toward their feature-family mean. S3 is a sensitivity analysis in which the server-stored enrolled template is exposed; it is outside the baseline and overlaps the helper-data questions reserved for E4.

| Budget | S0 baseline | S1 public thresholds | S2 feature schema | S3 exposed template | Random |
|---:|---:|---:|---:|---:|---:|
| 10 | 0.029% | 0.049% | 0.020% | 0.020% | 0.00% |
| 100 | 0.265% | 0.206% | 0.020% | 0.039% | 0.00% |
| 1,000 | 1.137% | 0.676% | 0.059% | 0.078% | 0.00% |
| 10,000 | 4.284% | 1.657% | 0.118% | 0.098% | 0.00% |

| Budget | Δ S1 vs S0 | Δ S2 vs S0 | Δ S3 vs S0 |
|---:|---:|---:|---:|
| 1,000 | −0.0046 | −0.0108 | −0.0106 |
| 10,000 | −0.0263 | −0.0417 | −0.0419 |

The deltas are changes in mean user exact-match rate. A small or negative delta is a measured result for this dataset and these models; it is not an argument that the side information is harmless in every deployment. S1 and S3 are explicit sensitivities and must not be presented as baseline attacker capabilities. S2 is a public-metadata estimator variant, not a new secret.

## 3.8 Per-user variation

| Quantity | Min / median / max across users |
|---|---:|
| Mean marginal min-entropy (test) | 0.301 / 0.464 / 0.689 |
| Σ marginal min-entropy, descriptive (test) | 9.338 / 14.386 / 21.374 |
| Plug-in joint Shannon (test) | 7.397 / 7.634 / 7.644 |
| Distinct words per 200 test attempts | 183.0 / 199.0 / 200.0 |
| Exact template match rate (test) | 0.000 / 0.000 / 0.005 |
| Mean Hamming to template (test) | 13.840 / 18.340 / 24.435 |
| S0 attempt success rate at budget 1,000 | 0.000 / 0.005 / 0.120 |

At budget 1,000 the S0 attacker recovers zero words for 21 of 51 users, and at least 10% of attempts for 1 user. Per-user heterogeneity is real, but it does not rescue the population claim: a secret must hold for every user, not only for the easiest ones.

## 3.9 Conditional and temporal diagnostics

| Conditioning | Joint-word cross-entropy | Mean per-bit cross-entropy | Note |
|---|---:|---:|---|
| Own enrolment, marginal | 30.996 bits | 0.9999 | Template-style per-bit model; target test is scored only |
| Own enrolment, Chow-Liu | 24.314 bits | 0.7843 | Tree fitted on the target's enrolment; test scored only |
| Auxiliary users, Chow-Liu | 24.556 bits | 0.7921 | Attacker predictor from other users |
| Exposed template, marginal | 31.004 bits | 1.0001 | Sensitivity; all-ones template cannot predict mostly-zero attempts |
| Previous attempt, enrolment model | 27.660 bits | 0.8923 | Model fitted on enrolment; previous attempt used as input |
| Previous attempt, in-sample | 0.033 bits | 0.0011 | Descriptive only; target test sequence used to measure repeatability |
| Previous attempt, in-sample worst-case H_min | 0.000 bits | — | The next word is often an observed word; not a deployment model |

The in-sample previous-attempt result is descriptive temporal predictability, not a model fitted on test for deployment. It shows that consecutive attempts are far more predictable than the marginal distribution suggests at the word level, while exact recovery from a single previous attempt remains rare (0.108% exact-match rate).

## 3.10 Suitability as a cryptographic secret

**Not suitable as a standalone cryptographic secret.** The measured per-bit mean marginal min-entropy is 0.4675 bits; the 31-bit word has at most 31 bits of entropy by construction; the per-user joint estimates are sample-limited; dependence and rank reduce the effective space; and all enrolled templates are identical. The 256-bit hash used downstream cannot create behavioural entropy. Hashing a low-entropy or degenerate word produces a longer string with the same underlying uncertainty; it does not turn a 31-bit representation into a 256-bit secret.

The practical guessing results reinforce the point. Even a baseline attacker with only auxiliary users' enrolment data recovers a non-zero fraction of exact test words within the frozen budgets, and the template-exposure sensitivity recovers the template itself at rank 1 for every user because of degeneracy. These are empirical results from this dataset and representation, not a universal bound for all keystroke biometrics.

Claims that are **not** supported by E3 and must not be made:

- that the sum of the 31 marginal min-entropies is the joint min-entropy;
- that a 31-bit representation contains 31 bits of entropy;
- that a 256-bit hash creates 256 bits of behavioural entropy;
- that the plug-in joint estimate is a formal lower bound;
- that the all-ones enrolled template is evidence of strong biometric stability;
- that side-information sensitivities S1–S3 are baseline attacker capabilities;
- that E3's entropy estimates validate or invalidate E1's authentication accuracy;
- that the guessing bound at 10,000 candidates is an entropy estimate.

---

# Part 4 — Specific corrections required

No correction changes the measured values or the negative conclusion. The following reporting and archival corrections are required before the paper is submitted.

1. **Label the guessing bounds as point-estimate upper bounds.** The values `log2(B/p)` use the observed success rate and are not confidence bounds. The final report does this; the paper must repeat the caveat.
2. **Define “coverage” explicitly.** The exported coverage is the Good–Turing sample coverage `1 − f1/n` (one minus the singleton fraction), not the fraction of the 2^31 word space that was observed. The paper should use the precise term.
3. **Describe S2 as a public-metadata estimator variant.** S2 does not add a new secret beyond the public schema. Its lower success rate is a property of the shrinkage model, not evidence that schema knowledge is harmless.
4. **Keep S1 and S3 out of the baseline.** S1 assumes the target's quantizer thresholds are public; S3 assumes the server-stored template is exposed. Both are sensitivities. The baseline is S0.
5. **Do not present the Miller-Madow or Chao-Shen per-user values as independent estimates.** They saturate at log2(200) = 7.644 bits because the sample is sparse. Report them as ceiling-limited diagnostics.
6. **Do not present template entropy 0.000 as a source lower bound.** It is the observed-support entropy of 51 identical words. It shows degeneracy, not a proof about all possible templates.
7. **Mark the previous-attempt in-sample conditional entropy as descriptive.** It is not a deployment model and it uses the target test sequence; it must not be confused with the leakage-free attacker models.
8. **Add a session-clustered bootstrap as a robustness check.** The current intervals resample users and treat each user's 200 attempts as exchangeable. Attempts are clustered within sessions 5–8. A session-within-user bootstrap would give more honest uncertainty for population claims.
9. **Commit and tag the E3 code, config and tests.** The run used base commit `30d18f3`, but the E3 implementation and results were uncommitted at run time. For archival reproducibility, commit them and record the new commit in the paper.
10. **Use the exact run ID and config hash** from this audit (`E3_20261204T134218Z_6158b7`, `796280...`) in the paper's reproducibility statement.

The audit already applied the cosmetic fixes that do not affect measurements: negative-zero formatting, the duplicated bootstrap point estimate, singular/plural wording, the stale `template_flip_probability` config comment, the within-user feature-correlation labels, and the guessing/joint-entropy figure legends.

---

# Part 5 — Decision: repeat or proceed?

**Decision: accept E3 as a valid negative entropy finding. Do not rerun E3 with the same representation. Do not start E4 with this representation.**

Reasons:

- The dataset, split, quantizer and attacker fitting are disciplined and reproducible.
- The measured values are stable across reruns; the headline processed tables are byte-identical.
- The negative conclusion follows from multiple independent measurements: template degeneracy, low marginal entropy, sample-limited joint estimates, exact linear identities, rank 21, session agreement that only tracks the marginal P(1), and non-zero exact-word guessing.
- No implementation defect was found that would change the conclusion.
- The remaining issues are reporting caveats and a stronger uncertainty analysis, not a reason to repeat the experiment.

The correct next step is representation redesign, not more tuning of the same quantizer. A redesigned representation should avoid the all-ones template degeneracy, reduce exact linear redundancy or account for it explicitly, and be frozen and re-evaluated through E1/E2/E3 before any E4 helper-data or device-secret claim.

E3's entropy estimates do not validate or invalidate E1's authentication accuracy. E1 remains the behavioural baseline; E2 remains the fuzzy-reconstruction negative result; E3 explains why the frozen representation cannot supply a cryptographic secret.

---

# Part 6 — Additional data required

To turn E3 from a dataset-specific negative finding into a stronger scientific claim, the following additional evidence is needed:

1. **More attempts per user.** Two hundred test attempts cannot estimate the entropy of a 2^31-valued source. A larger per-user sample would reduce the sample-ceiling problem, although it would still not cover the full word space.
2. **Session-clustered uncertainty.** Resample sessions within users, or use a hierarchical bootstrap, to reflect the dependence among attempts from the same session.
3. **A redesigned quantizer.** The current median/`>=`/tie→1 rule produces a constant all-ones template. A representation with user-specific, non-degenerate templates is a prerequisite for any secret claim.
4. **Free-text and cross-dataset validation.** The CMU benchmark is fixed-password. Results may differ for free-text typing and other populations.
5. **An independent attacker cohort.** The current attacker uses the other 50 users from the same dataset. A separate cohort would test generalisation.
6. **A formal entropy assessment.** If a cryptographic claim is required, use a validated entropy-source methodology on the redesigned representation, not only plug-in estimators on 200 attempts per user.
7. **Device-secret and helper-data experiments.** E4 should test whether a device-held secret plus a redesigned behavioural representation can provide the missing entropy and bind authentication to a device. E3 alone cannot answer that question.

---

<div class="page-break"></div>

# Summary for the research team

| Question | Answer |
|---|---|
| Is E3 valid and reproducible? | **Yes.** Frozen data, split and config; exact candidate generation; user-level bootstrap; stable processed tables. |
| Does the frozen 31-bit representation contain 31 bits of entropy? | **No.** It is a 31-bit encoding, not a 31-bit secret. |
| Is the descriptive 14.493-bit sum a joint entropy? | **No.** It is the sum of marginal min-entropies and must not be reported as joint. |
| What is the per-user joint entropy? | The plug-in estimate is 7.609 bits against a 7.644-bit sample ceiling; it is not a formal lower bound. |
| What is the pooled joint estimate? | 13.231 bits over 10,200 attempts, close to the log2(10,200) = 13.316-bit ceiling. |
| Are the bits independent? | **No.** Ten exact `DD = H + UD` identities, rank 21, and bit correlations up to 0.991. |
| Is the template stable? | Stable but degenerate: all 51 templates are the same all-ones word. |
| Can an auxiliary-data attacker guess fresh words? | **Yes, at non-zero rates:** 1.14% at 1,000 candidates and 4.28% at 10,000 for S0. |
| Does exposing the template help? | It recovers the template at rank 1 for 100% of users because of degeneracy; the fresh-attempt sensitivity is only 0.08% at 1,000. |
| Do S1–S3 improve the attack? | **Not at the larger budgets.** At 1,000 and 10,000 candidates they are equal or worse than S0; the budget-10 difference is 5 versus 3 successes. They are sensitivities, not baseline capabilities. |
| Is the representation suitable as a cryptographic secret? | **No.** Low marginal entropy, sample-limited joint estimates, dependence and degeneracy all preclude it. |
| Is a device secret still necessary? | **Yes.** The behavioural word cannot supply the sole secret; a device-held secret or equivalent helper data is required. |
| Should E4 start with this representation? | **No.** Redesign and refreeze the representation first. |
| Can E3 be reported? | **Yes, as a valid negative entropy finding**, with the caveats in Part 4. |

**Bottom line:** E3 is a clean, reproducible measurement of a weak representation. The frozen E1 31-bit word does not carry a cryptographic amount of behavioural entropy: the templates are identical, the marginal min-entropies are small, the joint estimates are capped by sample size, the features are rank-deficient, session agreement only tracks the marginal P(1), and an auxiliary-data attacker recovers exact words at non-zero rates. Preserve the negative finding, add the reporting caveats, commit the code, and redesign the representation before E4.
