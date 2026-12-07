# QPriv-ZTA — Experiment E2 Validation and Technical Audit

**Independent technical review of the fuzzy-reconstruction experiment**

| Document control | |
|---|---|
| Paper | QPriv-ZTA: A Privacy-Preserving Behavioral Biometric Continuous Authentication Framework for Zero Trust Architectures Using Post-Quantum Key Establishment |
| Experiment audited | E2 — Fuzzy Reconstruction |
| Run ID | `E2_20261203T101545Z_0ebb53` |
| Base code commit at run | `30d18f33e3b06e5f0e37b767ef79e19c7b6c89af` |
| Dataset | CMU Keystroke Dynamics Benchmark (`DSL-StrongPasswordData.csv`) |
| Dataset MD5 | `470235f96568f28f9ea0da62234ec857` |
| Dataset SHA-256 | `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33` |
| Split | Enrolment 1–3, validation 4, test 5–8; 51 users; 7,650 / 2,550 / 10,200 rows |
| BCH backend | `galois` 0.4.12; native `n = 31` support |
| Test split | 10,200 genuine + 510,000 impostor attempts |
| Test suite | **111 passed** |
| Audit date | 3 December 2026 |
| Overall verdict | **Valid as a negative-result experiment — no E2 rerun required; the frozen 31-bit representation is unsuitable for fuzzy reconstruction and must not proceed to E3** |

> **Scope.** E2 evaluates code-offset fuzzy reconstruction of the frozen E1 31-bit representation only. It does not validate the complete QPriv-ZTA framework, ZKP, ML-KEM, ML-DSA, continuous authentication or false-accepts-per-hour. The CMU dataset contains fixed-password attempts, not continuous free-text sessions.

<div class="page-break"></div>

## Contents

1. Audit basis
2. Part 1 — Overall E2 validation
3. Part 2 — Detailed verification table
4. Part 3 — Measurement and security analysis
5. Part 4 — Specific corrections required
6. Part 5 — Decision: repeat or proceed?
7. Part 6 — Additional data required
8. Summary for the research team

<div class="page-break"></div>

# Audit basis

I audited the actual E2 repository and regenerated the reported values from the exported artifacts, not only from the final report. Evidence inspected:

- Run ID `E2_20261203T101545Z_0ebb53`, base commit `30d18f3`
- `configs/config_e2.yaml`, merged with the frozen `configs/config.yaml`
- `src/fuzzy/quantizer.py`, `bch_encoder.py`, `helper_data.py`, `reconstruction.py`
- `src/experiments/run_e2.py`, `e2_plots.py`
- `results/raw/E2_reconstruction_scores.csv` — 650,250 rows (selected configuration only; the six-code validation sweep is recorded as aggregates in the processed files)
- `results/processed/E2_user_metrics.csv` — 663 rows (612 validation + 51 test)
- `results/processed/E2_parameter_comparison.csv` — 12 rows
- `results/processed/E2_aggregate_metrics.csv` — 117 rows including bootstrap CIs
- `results/processed/E2_selection.json`, `results/E2_summary.json`, `results/E2_report.md`
- All five E2 figures, execution log, environment report and timings
- Dataset hashes, split manifest and E1 output integrity
- Test suite: `python -m pytest tests -q` → **111 passed**

The audit recomputed pooled and macro rates, Hamming statistics, decoder outcomes, selection reproducibility, per-user reconciliation, bootstrap intervals, BCH parameters and matrix orthogonality. No predictions, thresholds or test labels were changed.

---

# Part 1 — Overall E2 validation

**Verdict: Valid as a negative result. The measured E2 values are reproducible, the test split was scored once after a validation-only freeze, and the experiment correctly concludes that the frozen E1 representation is unsuitable. E2 should not be rerun with the same representation; E3 must wait for a redesigned representation.**

The experimental discipline is sound:

- The official CMU dataset is intact: 51 users, 8 sessions, 50 repetitions, 31 timing features, 20,400 rows; MD5 and SHA-256 match.
- The split is the frozen temporal split: sessions 1–3 enrolment, session 4 validation, sessions 5–8 test.
- The quantizer thresholds and templates are fitted on enrolment only; fresh attempts use unchanged thresholds.
- The six BCH configurations are selected on validation only. No configuration met the pre-registered criterion, so the frozen fallback was recorded before test scoring.
- Test contains only one configuration and one quantizer. The diagnostic quantizer and the five unselected codes were never scored on test.
- Success requires an exact codeword match. Decoder status alone is not treated as success; miscorrections are counted separately.
- The exports contain no codeword, helper-data, template or raw-trace columns, and only pseudonymous identifiers.

The experiment also confirms the E1 audit's warning in the strongest possible way:

1. **The frozen 31-bit template is constant for every user.** All 51 templates are 31/31 ones under the E1 `median` + `>=` + tie→1 rule. The strict diagnostic gives 31/31 zeros for all 51 users. Mean bit agreement is 0.5024 (primary) and 0.5023 (diagnostic); all 31 bits are unstable at the 0.8 level.
2. **The helper data therefore leaks the enrolled codeword.** With constant `w`, `P = w XOR c` is a fixed public mask applied to `c`. The recorded “reconstruction” is not recovery of a user-specific secret.
3. **The selected fallback is not defensible.** `BCH_31_1_t15` has `k = 1` and `t = 15`; its key space is one bit and its measured genuine reconstruction rate is *lower* than its impostor rate. The report correctly labels it **NO** for defensibility.

The correct conclusion is not “tune BCH further.” It is “the representation is unsuitable for code-offset fuzzy reconstruction as frozen in E1.”

---

# Part 2 — Detailed verification table

| Validation criterion | Status | Evidence / issue identified | Required action |
|---|---|---|---|
| Dataset identity and hashes | **PASS** | MD5 `470235f96568f28f9ea0da62234ec857`; SHA-256 `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33`; 20,400 rows | Cite the official CMU dataset and hashes |
| Temporal split 1–3 / 4 / 5–8 | **PASS** | 7,650 enrolment, 2,550 validation, 10,200 test; 150/50/200 per user | None |
| Quantizer fitted on enrolment only | **PASS** | `fit_quantizers()` receives enrolment rows only; `transform_bits()` never refits thresholds; tests cover this | None |
| Validation-only configuration selection | **PASS** | Selection uses `validation` rows only; `test_used_for_selection = false`; selection rule is in `config_e2.yaml` | None |
| Validation sweep provenance | **PASS with note** | All 12 validation rows (6 codes × 2 quantizers) are recorded in `E2_parameter_comparison.csv` and `E2_user_metrics.csv`; the raw per-attempt export contains only the selected code | Archive processed sweep tables; per-attempt reruns are not required |
| Test scored once after freeze | **PASS** | `E2_selection.json` written before test loop; test contains only `BCH_31_1_t15` and `median_ge_tie1` | None |
| No test leakage into diagnostic quantizer | **PASS** | Diagnostic evaluated on validation only; no diagnostic test rows exist | Preserve this restriction |
| BCH `n = 31` support | **PASS** | `galois` 0.4.12 constructs primitive binary BCH over GF(2^5); no padding, truncation or remapping | Document native support in paper |
| BCH parameters and matrices | **PASS** | Recomputed `d`, `t`, generator polynomial, generator matrix and parity-check matrix for all six codes; all match; `G H^T = 0` over GF(2) | Archive `E2_summary.json` with matrices |
| Supported `t` values | **PASS** | `t = 1, 2, 3, 5, 7, 15`; no distinct `t = 4` code for `n = 31`; `k = 11` is the `t = 5` code | State in paper; do not imply a `t = 4` code |
| Code-offset construction | **PASS** | Implementation and tests confirm `P = w XOR c`; helper record contains only `P`, not `c` | None |
| Exact-codeword success criterion | **PASS** | `reconstruct_batch()` compares decoded output to the enrolled codeword; tests include a deliberate miscorrection that returns a valid but wrong codeword | None |
| Bounded-distance correction | **PASS** | Maximum `corrected_errors` is 15, exactly the selected `t`; no claim beyond `t` | None |
| Encode/decode and `H·c = 0` tests | **PASS** | All six codes; random and exact codewords; cross-checked against `galois` | None |
| Correction within `t` | **PASS** | Weight-`t` errors recover the original codeword for all tested codes | None |
| Behaviour beyond `t` | **PASS** | Beyond-`t` test confirms the original is not always recovered and reported corrections stay within `t` | None |
| Helper-data corruption | **PASS** | One-bit corruption is corrected; corruption beyond `t` fails; helper records contain no codeword field | None |
| Quantizer consistency with E1 | **PASS** | Primary thresholds and template match `BitQuantizer` exactly on synthetic data | None |
| No test leakage in exports | **PASS** | Raw CSV has no forbidden codeword/helper/parity/secret columns; no 31-bit binary-valued columns | None |
| Test attempt counts | **PASS** | 10,200 genuine + 510,000 impostor = 520,200 test attempts; validation 2,550 + 127,500 | None |
| Per-user reconciliation | **PASS** | Every user has exactly 200 genuine and 10,000 impostor test attempts; per-user rates match raw counts | None |
| Macro and pooled rates | **PASS** | Pooled and macro genuine rates both 22.2451%; impostor both 39.5729% | None |
| Hamming mean/median/SD | **PASS** | Genuine 18.891 / 19 / 4.584; impostor 16.979 / 17 / 6.304 | Report distribution, not only means |
| Decoder failures and miscorrections | **PASS** | 0 uncorrectable failures; 7,931 genuine and 308,178 impostor miscorrections; status is not used as success | Keep miscorrection column in paper |
| User-level bootstrap CIs | **PASS** | 2,000 resamples, 95% percentile, users resampled; independently reproduced from per-user metrics | Add CIs to paper table |
| Selection reproducibility | **PASS** | Recomputing the rule returns `BCH_31_1_t15`; no configuration meets genuine ≥ 0.80 and impostor ≤ 0.01; selected record matches | Preserve selection JSON |
| Defensible configuration exists | **FAIL (expected negative finding)** | Best validation genuine is 27.33%, with impostor 43.75%; no code meets the thresholds | Report “no defensible configuration” |
| Template is user-specific | **FAIL (expected negative finding)** | All 51 primary templates are all ones; all 51 diagnostic templates are all zeros; 31/31 bits unstable | Do not call this a biometric template |
| Helper data hides the codeword | **FAIL (security consequence)** | Constant `w` means `P = w XOR c` reveals `c` up to a public constant; `k = 1` gives a one-bit key | Report as a failed fuzzy extractor, not a secure design |
| Genuine rate exceeds impostor rate | **FAIL (expected negative finding)** | Test genuine 22.25% vs impostor 39.57%; Youden J = −0.1733 | Do not claim authentication utility |
| E1 outputs unchanged | **PASS** | Integrity check reports 11 E1 files unchanged; git status shows no modified tracked E1 result files | None |
| E3 not started | **PASS** | No E3 source or result artifacts exist | Do not start E3 with this representation |
| Reproducibility metadata | **PARTIAL** | E2 code/config/tests were uncommitted at run time; selection JSON has `selected_at_utc` but no explicit run ID; `requirements.txt` now includes `galois==0.4.12` after this audit | Commit/tag code; add run ID to selection record |
| Latency measurement | **PASS with note** | 2,040 deterministic samples, 100 warm-up decodes, median 0.0739 ms, P95 0.1044 ms; latency is not measured for every attempt | Label as sampled decode latency |
| Statistical independence | **INSUFFICIENT EVIDENCE** | 200 genuine attempts per user are clustered within sessions 5–8; CIs resample users but not sessions | Use session/user cluster bootstrap for inferential claims |
| External validity | **INSUFFICIENT EVIDENCE** | One fixed-password dataset; no free-text or cross-dataset validation | Limit claims to the CMU benchmark |
| Test-suite meaning | **PASS with caveat** | 111 tests validate implementation and invariants, not statistical or security adequacy | State this distinction in paper |

---

# Part 3 — Measurement and security analysis

## 3.1 Corrected E2 result table

The selected configuration is `BCH_31_1_t15` `[n=31, k=1, d=31, t=15]`. Test is a single frozen evaluation; CIs are 95% user-level percentile bootstrap intervals with 2,000 resamples.

| Quantity | Measured | 95% CI | Note |
|---|---:|---:|---|
| Genuine reconstruction | 22.25% | 18.31–26.76% | 2,269 / 10,200 |
| Impostor reconstruction | 39.57% | 32.92–46.05% | 201,822 / 510,000 |
| Youden J | −0.1733 | −0.2493 to −0.0923 | Negative: genuine worse than impostor |
| Genuine Hamming mean | 18.891 | 18.251–19.576 | Distance to all-ones template |
| Impostor Hamming mean | 16.979 | 15.992–18.034 | Genuine is farther away |
| Genuine miscorrection rate | 77.75% | 73.17–81.87% | Wrong valid codeword returned |
| Impostor miscorrection rate | 60.43% | 53.99–66.84% | Wrong valid codeword returned |
| Decoder failures | 0 / 0 | — | `k=1` majority decoder always returns a codeword |
| Median decode latency | 0.0739 ms | — | 2,040 sampled attempts |
| P95 decode latency | 0.1044 ms | — | 2,040 sampled attempts |

Per-user dispersion is large:

- Genuine test success: min 1.50%, median 22.50%, max 61.00%, SD 15.70 pp.
- Impostor test success: min 0.46%, median 41.37%, max 90.06%, SD 23.84 pp.
- 12 of 51 users have a positive per-user Youden J, but the median per-user J is −14.6 pp and the macro J is −17.3 pp. The positive users are not evidence of a usable population-level system.

## 3.2 Validation sweep

Primary quantizer, validation session 4 only:

| Config | Genuine % | Impostor % | Youden J | Genuine Hamming | Impostor Hamming |
|---|---:|---:|---:|---:|---:|
| `[31,26]`, t=1 | 0.08 | 0.40 | −0.0033 | 18.31 | 16.47 |
| `[31,21]`, t=2 | 0.08 | 1.08 | −0.0100 | 18.31 | 16.47 |
| `[31,16]`, t=3 | 0.12 | 2.17 | −0.0205 | 18.31 | 16.47 |
| `[31,11]`, t=5 | 0.55 | 5.41 | −0.0487 | 18.31 | 16.47 |
| `[31,6]`, t=7 | 1.37 | 9.86 | −0.0848 | 18.31 | 16.47 |
| `[31,1]`, t=15 | 27.33 | 43.75 | −0.1642 | 18.31 | 16.47 |

No configuration meets the pre-registered genuine ≥ 80% and impostor ≤ 1% requirement. The Hamming columns are identical across codes because Hamming distance is computed before BCH decoding and does not depend on the code.

Diagnostic quantizer (`value > threshold`, tie→0, all-zero template), validation only:

| Config | Genuine % | Impostor % | Youden J |
|---|---:|---:|---:|
| `[31,26]`, t=1 | 0.16 | 0.91 | −0.0075 |
| `[31,21]`, t=2 | 0.24 | 2.07 | −0.0184 |
| `[31,16]`, t=3 | 0.94 | 3.76 | −0.0282 |
| `[31,11]`, t=5 | 5.37 | 8.89 | −0.0352 |
| `[31,6]`, t=7 | 15.29 | 15.62 | −0.0033 |
| `[31,1]`, t=15 | 73.14 | 56.33 | +0.1680 |

The diagnostic is better than the primary on validation, but it still accepts 56% of impostors and is still a constant all-zero template. It was correctly not scored on test. It shows that the `>=`/tie-to-1 choice is not the only problem: the representation itself is degenerate.

## 3.3 Why the representation fails

For each feature, the E1 threshold is the median of 150 enrolment values. With `value >= threshold → 1`, at least 75 of the 150 bits are 1 for every feature. The majority bit is therefore 1 or an exact tie, and the tie rule maps ties to 1. The result is an **all-ones template for every user**, not because the users behave similarly but because the quantizer is mathematically forced to produce that outcome. The strict `>` rule symmetrically forces an all-zero template; the tie rule only chooses which constant survives.

This has three consequences:

1. **No user-specific template entropy.** The template is identical across users, so the “enrolment template” carries no identity information.
2. **Helper data reveals the codeword.** With constant `w`, `P = w XOR c` is a public fixed mask applied to `c`. Anyone holding `P` can recover `c` (up to the known constant). This is not a secure sketch.
3. **The BCH code is doing distance thresholding, not secret recovery.** For `k = 1`, the code has two codewords. The decoder is a majority vote. In the primary setting, success is exactly equivalent to `Hamming(w', w) ≤ 15`; the audit verified this identity for all 520,200 test rows. Genuine attempts have a mean distance of 18.89, impostors 16.98, so impostors fall inside the radius more often. That is why the measured genuine rate is *lower* than the impostor rate.

The `k = 1`, `t = 15` code is the only configuration with a non-negligible success rate because the mean distance is near 15.5. It is also the least useful configuration: one-bit key, 39.57% impostor acceptance and a helper record that reveals the codeword.

## 3.4 What E2 proves and does not prove

E2 **does** prove:

- The exact frozen E1 representation is unsuitable for code-offset fuzzy reconstruction.
- The measured negative result is not a decoder bug or a sign error.
- The BCH implementation, exact-codeword check and helper-data construction behave as specified.
- A validation-only selection rule can reject all six configurations, and the experiment can report that outcome honestly.

E2 **does not** prove:

- That fuzzy extraction is impossible for keystroke dynamics.
- That another quantizer, feature set or fusion method cannot work.
- That the full QPriv-ZTA framework, ZKP, ML-KEM or ML-DSA is secure or functional.
- That the selected `t = 15` fallback is a deployable authentication configuration.

## 3.5 Relationship to the E1 audit

The E1 audit recommended redesigning the quantizer before E2. E2 instead reused the frozen E1 representation, because that is what the E2 specification required: E2 must test the frozen representation, not silently replace it. The correct interpretation is therefore:

- E2 is a **confirmatory negative result**, not a failed attempt to make the old representation work.
- The E1 audit’s recommendation remains open: a new representation must be designed and validated before any E3 fuzzy-extractor claim.
- Reusing the old representation was necessary to establish that the E1 negative finding propagates to reconstruction; changing it inside E2 would have destroyed the comparison.

---

# Part 4 — Specific corrections required

## Before submitting E2 to the paper

1. **Present E2 as a negative result.** Do not describe 22.25% genuine / 39.57% impostor as a working fuzzy extractor, authentication result or key-recovery result.
2. **State the helper-data leak explicitly.** With a constant template, `P = w XOR c` reveals the codeword. `k = 1` means the effective key is one bit. This is a security failure, not only a low-accuracy result.
3. **Keep the selected configuration labelled non-defensible.** The report already says “Defensible: NO”; preserve that label in the paper and do not present `[31,1,31]` as a recommended code.
4. **Report the exact numbers and CIs.** Use the table in §3.1, not only point estimates. Include miscorrections and decoder failures.
5. **State the test scope.** Only `BCH_31_1_t15` and the primary quantizer were scored on test. The diagnostic and the other five codes are validation-only.
6. **Describe latency correctly.** The 0.0739 ms median is a sampled decode latency (2,040 attempts), not an end-to-end authentication latency.
7. **Archive the run.** Commit or tag the E2 source, configuration and tests; archive `results/raw/E2_reconstruction_scores.csv` (about 105 MB) separately; add the run ID to the selection record. `galois==0.4.12` has now been added to `requirements.txt`.
8. **Preserve the E1 negative finding.** Cite the E1 audit and the all-ones template result. Do not imply E2 repaired E1.

## Before starting E3

1. **Do not proceed with the frozen 31-bit representation.** It cannot support a secure fuzzy extractor.
2. **Redesign the quantizer.** Avoid median ties and constant templates. Possible directions: rank/quantile coding with deterministic tie-breaking, per-bit reliability weighting, feature selection, multiple attempts per bit, or a representation that preserves within-user and between-user variation.
3. **Add a degeneracy gate.** Reject any template that is constant, has low per-bit entropy, or has bit agreement below a pre-registered stability threshold. The gate must run on enrolment/validation before test.
4. **Measure the bit error rate before choosing BCH.** Select `n`, `k`, `t` from the measured genuine bit error distribution and a pre-registered FAR target, not from the largest available `t`.
5. **Require a defensible operating point.** Genuine reconstruction must be high and impostor reconstruction must be near zero; a negative Youden J is an automatic rejection.
6. **Add statistical and security analysis.** Use session/user cluster bootstrap, report per-user dispersion, and analyse helper-data leakage and key entropy.
7. **Pre-register the new experiment.** Freeze the representation, selection rule and thresholds on enrolment/validation before scoring test once.

---

# Part 5 — Decision: repeat or proceed?

**Do not repeat E2 with the same inputs.** The measured result is reproducible and the negative conclusion is the correct result. A rerun would produce the same failure and would not answer a new question.

**E2 can be reported** as a valid negative-result experiment after the reporting corrections above.

**Do not start E3 with this representation.** E3 depends on a usable fuzzy extractor; the current template is constant, the helper data reveals the codeword, and the best fallback is a one-bit key with 39.57% impostor acceptance. Proceeding would produce a security claim that the data do not support.

The correct next step is a **representation redesign and a new E2-style validation**, not a larger BCH sweep and not an E3 run.

---

# Part 6 — Additional data required

To move beyond the negative result, the following would be needed:

- A redesigned quantizer with measured per-bit stability, template entropy and non-constant templates for all users.
- A validation split used to choose the representation and BCH parameters before a single frozen test run.
- A bit-error-rate distribution for genuine attempts, with a target compatible with the chosen `t`.
- A security analysis of the helper data: what an attacker learns, key entropy, and resistance to linkage.
- Session-level or user-level cluster bootstrap for inferential claims; the current intervals are descriptive.
- At least one additional dataset or a free-text cohort before claiming external validity.
- An archived, committed source snapshot and a documented environment (`requirements.txt` now includes `galois==0.4.12`).
- If the paper needs a positive fuzzy-extractor result, a representation that is not derived from the failing E1 `median`/`>=`/tie→1 construction.

---

# Summary for the research team

| Question | Answer |
|---|---|
| Are the E2 measured values reproducible? | **Yes.** Pooled/macro rates, Hamming statistics, per-user rates, selection and bootstrap CIs reproduce from the exported artifacts. |
| Was the split/threshold/test discipline sound? | **Yes.** Enrolment-only fitting, validation-only selection, one frozen test evaluation. |
| Is `n = 31` BCH support correct? | **Yes.** `galois` 0.4.12; `[n,k,d]`, `t`, generator polynomial, generator/parity-check matrices and `G H^T = 0` all verified. |
| Did any configuration meet the pre-registered criterion? | **No.** Best validation genuine is 27.33% with 43.75% impostor; the requirement was genuine ≥ 80% and impostor ≤ 1%. |
| Is the selected `[31,1,31]` configuration defensible? | **No.** It is a one-bit key, its helper data reveals the codeword, and its test genuine rate (22.25%) is below its impostor rate (39.57%). |
| Is the frozen 31-bit representation suitable for fuzzy extraction? | **No.** It produces a constant all-ones template for all 51 users; the strict rule produces all zeros. |
| Is E2 a decoder bug or sign error? | **No.** The audit verified all corrections stay within `t` and success equals `distance ≤ 15` for all 520,200 test rows. |
| Should E2 be rerun? | **No.** The negative result is valid and reproducible. |
| Can E3 start? | **No.** A new representation must be designed, validated and frozen first. |
| Can E2 be reported? | **Yes, as a negative result**, after the reporting corrections in Part 4. |

**Bottom line:** E2 is a clean, reproducible negative result. The frozen E1 31-bit representation is degenerate: every user receives the same all-ones template (or the same all-zero template under the strict rule), the helper data reveals the codeword, and the best BCH fallback is a one-bit key with a 39.57% impostor reconstruction rate. This is exactly the outcome the E1 audit warned about. Preserve the negative finding, correct the reporting, do not start E3, and redesign the representation before the next fuzzy-reconstruction experiment.
