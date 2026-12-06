# QPriv-ZTA — Experiment E1: Behavioral Accuracy

**Research report (measured results, not expected values)**

| Item | Value |
|---|---|
| Experiment | E1 — Behavioral Accuracy |
| Run ID | `E1_20261202T184428Z_e96c2c` |
| Run date | 2026-12-02 18:44 UTC (2026-12-03 local) |
| Code commit (run) | `96dac8c54806bc9ecf31c955a56e53ab61de1f8e` |
| Configuration | `configs/config.yaml` (frozen) |
| Random seed | `20241202` |
| Dataset | CMU Keystroke Dynamics Benchmark (`DSL-StrongPasswordData.csv`) |
| Dataset MD5 | `470235f96568f28f9ea0da62234ec857` |
| Dataset SHA-256 | `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33` |
| Primary detector | Regularised one-class Mahalanobis distance |
| Secondary detectors | Euclidean and Manhattan distance |
| Quantization | 31-bit per-feature median, `>=` bit rule, majority template |
| Test suite | 68 tests passed |

> **Scope statement.** These are classifier/matcher-only baseline results. They are
> **not** the accuracy of the complete QPriv-ZTA framework, and they do not
> include fuzzy reconstruction, helper data, ZKP, ML-KEM or ML-DSA. The CMU
> benchmark contains fixed-password typing attempts, not continuous free-text
> sessions; no false-accepts-per-hour or real-time detection claim is made.

---

## Executive summary

- The three distance detectors carry a clear behavioral signal. Macro-average
  test ROC-AUC was **0.892** for Mahalanobis, **0.890** for Euclidean and
  **0.900** for Manhattan.
- Macro-average test EER was **16.77%** (Mahalanobis), **16.40%** (Euclidean) and
  **15.27%** (Manhattan). At the validation-frozen threshold, the Mahalanobis
  detector accepted **13.87%** of impostor trials and rejected **20.29%** of
  genuine trials.
- Performance varied strongly between users. Mahalanobis per-user EER ranged
  from **1.00%** to **43.50%** (median 16.81%, SD 9.70 percentage points).
  Only 15 of 51 users had an EER below 10%.
- Temporal drift is visible: the mean validation EER of the Mahalanobis model
  was 14.37%, while its test EER was 16.77%; test EER was worse than validation
  EER for 34 of 51 users.
- The frozen 31-bit median/majority quantizer produced an **all-ones template
  for every user** and performed **worse than chance** on test
  (EER **57.10%**, AUC **0.403**). Genuine test attempts were, on average,
  *farther* from the template than impostor attempts. This is a negative result
  for the first-pass representation and a direct reason to revise the quantizer
  before E2.
- The full batch pipeline ran in **10.99 s** on a commodity laptop. This is a
  static experiment runtime, not per-authentication latency.

---

## 1. Aim and objectives

**Aim.** Evaluate how reliably the selected behavioral representation
distinguishes a genuine enrolled user from impostors during repeated
authentication, using genuine and impostor attempts separated from enrolment in
time.

**Objectives**

1. Establish a classifier/matcher-only baseline before adding fuzzy
   reconstruction or cryptographic components.
2. Measure FAR, FRR, EER and ROC-AUC on test sessions that were not used for
   fitting or threshold selection.
3. Quantify variation between users rather than reporting only one overall
   average.
4. Test whether the first-pass 31-bit quantized representation is stable enough
   to justify the E2 reconstruction work.
5. Record execution time, software versions, random seeds and the exact
   configuration so the experiment is reproducible.

---

## 2. Experimental methodology

### 2.1 Dataset

The CMU Keystroke Dynamics Benchmark Dataset (Killourhy & Maxion, DSN 2009)
was downloaded from the official page:

- <https://www.cs.cmu.edu/~keystroke/>
- File: `data/raw/DSL-StrongPasswordData.csv`

The file contains 51 typists, 8 sessions, 50 correct repetitions per session,
31 timing features and 20,400 rows. The first three columns (`subject`,
`sessionIndex`, `rep`) are labels only and are **never** used as biometric
features. The 31 features are 11 hold times (`H.*`), 10 keydown-keydown times
(`DD.*`) and 10 keyup-keydown times (`UD.*`). Negative `UD` values are valid and
were retained (22,118 such values in this file).

Data validation checked:

- exact schema and 31 feature columns;
- 51 subjects, 8 sessions, 50 repetitions per subject-session;
- zero missing values and zero duplicate `(subject, sessionIndex, rep)` keys;
- finite numeric features;
- complete 400 rows per subject.

No trial was imputed, clipped or silently removed. A malformed dataset raises a
`DatasetValidationError`.

### 2.2 Temporal split and leakage control

| Sessions | Purpose | Attempts per subject |
|---|---|---:|
| 1–3 | Enrolment: fitting, scaling, covariance, quantizer thresholds and template | 150 |
| 4 | Validation: threshold selection only | 50 |
| 5–8 | Final test: scored once after threshold freeze | 200 |

The split was written to `configs/split_manifest.csv`. It covers all 20,400
attempts; each attempt key appears in exactly one split; and every subject
contributes 150 / 50 / 200 attempts to enrolment / validation / test.

Leakage controls:

- standardisation, covariance, quantizer thresholds and the enrolled template
  are fitted on enrolment attempts only;
- acceptance thresholds are selected on session 4 only and then frozen;
- sessions 5–8 are not used for fitting or threshold selection;
- the test split is scored once, after all thresholds are frozen.

EER and AUC are computed from test scores as descriptive ranking summaries. The
deployed acceptance threshold itself is never selected from test data.

### 2.3 Primary detector: regularised one-class Mahalanobis

For each target user:

1. Compute the enrolment mean `mu` and covariance `Sigma` from the 150
   enrolment attempts.
2. Regularise the covariance:
   `Sigma_reg = Sigma + lambda * (trace(Sigma) / 31) * I`, with `lambda = 1e-3`.
3. Score an attempt as
   `d(x) = sqrt((x - mu)^T Sigma_reg^{-1} (x - mu))`.

The 31 CMU features contain 10 exact linear dependencies because
`DD = H + UD`; the empirical covariance therefore has rank 21 and is singular.
The relative ridge is a fixed numerical-stability choice made before test
evaluation, not a test-tuned hyperparameter.

**Score direction.** `d(x)` is a non-negative anomaly distance: larger = more
dissimilar. The similarity used for ROC-AUC is `-d(x)`. An attempt is accepted
when `d(x) <= threshold`.

### 2.4 Secondary baselines: Euclidean and Manhattan

Both baselines standardise each feature using enrolment-only mean and standard
deviation, then compute the distance from the standardised enrolment centroid:

- Euclidean: `sqrt(sum_j (z_j - c_j)^2)`
- Manhattan: `sum_j |z_j - c_j|`

The same score direction and acceptance rule are used.

### 2.5 Threshold selection

For each user and detector, validation distances were formed from:

- 50 genuine validation attempts (the user's session 4);
- 2,500 impostor validation attempts (the other 50 subjects' session 4).

The validation ROC was scanned with the rule `accept if distance <= t`. The
threshold was set to the linearly interpolated point where FAR = FRR. This
threshold was frozen before test scoring. The method is implemented in
`src/metrics.py` and documented in the code.

### 2.6 31-bit quantization baseline

For each user and each of the 31 features:

1. threshold = median of the 150 enrolment values;
2. bit = 1 if the value is `>=` the threshold, otherwise 0;
3. enrolled template = bitwise majority across the 150 enrolment bit-vectors;
4. an exact majority tie is broken to 1;
5. validation/test attempts use the **unchanged** enrolment thresholds;
6. Hamming distance between the fresh bit-vector and the template is the
   anomaly distance; its acceptance threshold is selected on validation and
   frozen before test.

Fuzzy reconstruction, BCH codes, helper data and ZKP are **not** part of E1.

### 2.7 Metrics

- **FAR** = impostor attempts accepted / total impostor attempts.
- **FRR** = genuine attempts rejected / total genuine attempts.
- **EER** = error rate at the interpolated validation or test ROC point where
  FAR = FRR.
- **ROC-AUC** = area under the ROC curve with genuine as the positive class and
  similarity = `-distance`.
- **TP/FP/TN/FN** are counted at the frozen threshold.
- **Confidence intervals** are 95% percentile intervals from 2,000
  user-level bootstrap resamples (resampling the 51 users, not individual
  typing attempts).

### 2.8 Implementation and tests

The pipeline is modular:

`data_loader.py` → `split_dataset.py` → `preprocessing.py` →
`behavioral_model.py` / `quantization.py` → `metrics.py` →
`visualization.py` → `run_e1.py`.

The pytest suite covers dataset loading, missing/duplicate detection, session
splitting, leakage prevention, feature extraction, quantization correctness,
threshold selection, FAR/FRR, ROC-AUC, EER and bootstrap behaviour.

---

## 3. Hardware and software configuration

| Item | Value |
|---|---|
| Operating system | Windows 11 Home Single Language, version 10.0.26300, 64-bit |
| CPU | AMD Ryzen 7 7730U with Radeon Graphics |
| Physical / logical cores | 8 / 16 |
| RAM | 15.34 GiB total |
| Python | 3.13.14 |
| NumPy | 2.4.4 |
| pandas | 3.0.2 |
| SciPy | 1.18.1 |
| scikit-learn | 1.9.1 |
| Matplotlib | 3.10.8 |
| PyYAML | 6.0.4 |
| pytest | 9.2.0 |
| psutil | 7.2.2 |
| Git commit | `96dac8c54806bc9ecf31c955a56e53ab61de1f8e` |

The complete environment report is in `logs/E1_environment.json`.

---

## 4. Dataset and split information

| Property | Value |
|---|---|
| Rows | 20,400 |
| Subjects | 51 |
| Sessions | 8 |
| Repetitions per subject-session | 50 |
| Timing features | 31 |
| Missing values | 0 |
| Duplicate attempt keys | 0 |
| Negative UD values (retained) | 22,118 |
| Enrolment attempts | 7,650 (51 × 150) |
| Validation attempts | 2,550 (51 × 50) |
| Test attempts | 10,200 (51 × 200) |

For each target user, the test set contains 200 genuine attempts and 10,000
impostor attempts (50 other subjects × 200 attempts). Across the 51 target
users, the raw score file therefore contains 10,200 genuine rows and 510,000
impostor rows. Impostor attempts are reused across target users, following the
balanced CMU-style design; this is discussed in the limitations.

---

## 5. Measured results

### 5.1 Aggregate performance

Table 1 reports the macro-average across the 51 users, with 95% user-bootstrap
confidence intervals. Table 2 reports dispersion and confusion counts.

**Table 1 — Macro-average test performance (test sessions 5–8)**

| Model | FAR mean (95% CI) | FRR mean (95% CI) | EER mean (95% CI) | ROC-AUC mean (95% CI) | Accuracy mean |
|---|---:|---:|---:|---:|---:|
| Mahalanobis | 0.1387 (0.1162–0.1635) | 0.2029 (0.1649–0.2445) | 0.1677 (0.1414–0.1938) | 0.8919 (0.8676–0.9142) | 0.8601 |
| Euclidean | 0.1334 (0.1111–0.1584) | 0.2055 (0.1624–0.2512) | 0.1640 (0.1367–0.1922) | 0.8898 (0.8632–0.9140) | 0.8652 |
| Manhattan | 0.1055 (0.0859–0.1249) | 0.2311 (0.1744–0.2926) | 0.1527 (0.1224–0.1842) | 0.8999 (0.8705–0.9266) | 0.8921 |
| 31-bit Hamming | 0.4906 (0.4363–0.5490) | 0.6522 (0.6003–0.7061) | 0.5710 (0.5227–0.6181) | 0.4026 (0.3424–0.4630) | 0.5062 |

**Table 2 — Per-user dispersion and confusion counts at the frozen threshold**

| Model | Median EER | SD EER | Min EER | Max EER | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Mahalanobis | 0.1681 | 0.0970 | 0.0100 | 0.4350 | 8,130 | 70,724 | 439,276 | 2,070 |
| Euclidean | 0.1548 | 0.1051 | 0.0050 | 0.4541 | 8,104 | 68,029 | 441,971 | 2,096 |
| Manhattan | 0.1242 | 0.1122 | 0.0005 | 0.4600 | 7,843 | 53,782 | 456,218 | 2,357 |
| 31-bit Hamming | 0.5780 | 0.1739 | 0.1588 | 0.9080 | 3,548 | 250,221 | 259,779 | 6,652 |

The three distance detectors cluster around 15–17% EER and 0.89–0.90 AUC.
Manhattan has the best EER, AUC and accuracy point estimates, but its bootstrap
interval overlaps those of Mahalanobis and Euclidean; no formal significance
test was performed. Manhattan also has the highest FRR at the frozen threshold,
so its lower FAR is a trade-off rather than a uniformly better operating point.

### 5.2 Per-user performance

The average hides large user-to-user differences. For the primary Mahalanobis
model:

- per-user EER: median **16.81%**, SD **9.70 percentage points**, range
  **1.00%–43.50%**;
- 15/51 users had EER below 10%;
- 24/51 users had EER below 15%;
- per-user ROC-AUC ranged from **0.638** to **0.9996**.

**Table 3 — Best and worst Mahalanobis users (test sessions 5–8)**

| Group | Pseudonym | EER | FAR | FRR | ROC-AUC |
|---|---|---:|---:|---:|---:|
| Best | U031 | 0.0100 | 0.0038 | 0.0200 | 0.9996 |
| Best | U046 | 0.0400 | 0.0178 | 0.0550 | 0.9832 |
| Best | U038 | 0.0450 | 0.0414 | 0.0450 | 0.9873 |
| Best | U013 | 0.0500 | 0.0663 | 0.0350 | 0.9867 |
| Best | U019 | 0.0500 | 0.0666 | 0.0350 | 0.9878 |
| Worst | U029 | 0.3184 | 0.2118 | 0.4400 | 0.7526 |
| Worst | U048 | 0.3250 | 0.5105 | 0.1500 | 0.7324 |
| Worst | U041 | 0.3400 | 0.2787 | 0.4050 | 0.7264 |
| Worst | U027 | 0.3800 | 0.2443 | 0.5950 | 0.6589 |
| Worst | U002 | 0.4350 | 0.1898 | 0.5950 | 0.6381 |

**Table 4 — Validation versus test EER**

| Model | Validation EER mean | Test EER mean | Absolute change | Users with test EER > validation EER | Pearson correlation |
|---|---:|---:|---:|---:|---:|
| Mahalanobis | 0.1437 | 0.1677 | +0.0240 | 34/51 | 0.708 |
| Euclidean | 0.1381 | 0.1640 | +0.0259 | 30/51 | 0.679 |
| Manhattan | 0.1122 | 0.1527 | +0.0405 | 40/51 | 0.759 |
| 31-bit Hamming | 0.5633 | 0.5710 | +0.0077 | 25/51 | 0.903 |

The validation split is only moderately predictive of test performance for the
three distance models. Thresholds selected on session 4 produced lower test FAR
than FRR (e.g. Mahalanobis 13.87% FAR vs 20.29% FRR), consistent with genuine
scores shifting upward in later sessions.

### 5.3 ROC and DET curves

![E1 ROC curves](../figures/E1_roc_curve.png)

**Figure 1.** Macro-average ROC curves for the four representations. The shaded
band is the per-user interquartile range for Mahalanobis; faint lines are
individual users. The quantized Hamming curve falls below the chance diagonal.

![E1 DET curves](../figures/E1_det_curve.png)

**Figure 2.** DET curves on probit axes. Mahalanobis, Euclidean and Manhattan
track each other closely; Hamming is far above them. Dots mark the mean EER
operating points.

### 5.4 Genuine versus impostor score distributions

![E1 score distribution](../figures/E1_score_distribution.png)

**Figure 3.** Mahalanobis distance divided by each user's frozen threshold.
Genuine attempts cluster below 1 (acceptance region); impostor attempts lie
further to the right. The 2,601 values above the 99.5th percentile are omitted
from the plotted range and reported in the annotation.

For raw Mahalanobis distances, the genuine mean was 5.15 (median 4.66) versus
10.70 (median 8.98) for impostors. The same direction held for Euclidean
(5.73 vs 12.15) and Manhattan (24.09 vs 48.44).

### 5.5 FAR and FRR at the frozen threshold

![E1 FAR and FRR comparison](../figures/E1_far_frr_comparison.png)

**Figure 4.** Macro-average FAR and FRR at the validation-frozen threshold.
Manhattan has the lowest FAR (10.55%) but the highest FRR (23.11%); Mahalanobis
and Euclidean sit between. Hamming is unusable at this operating point.

### 5.6 Per-user EER

![E1 per-user EER](../figures/E1_per_user_eer.png)

**Figure 5.** Per-user EER, sorted by the Mahalanobis value. Bars are
Mahalanobis; diamonds are the 31-bit Hamming representation for the same user.
Hamming is worse for most users, and no Hamming user had EER below 15%.

### 5.7 Quantization analysis

**Table 5 — Frozen 31-bit representation (test sessions 5–8)**

| Quantity | Measured value |
|---|---:|
| Template 1-bits per user (mean / min / max) | 31 / 31 / 31 |
| Mean per-bit agreement with template | 0.5024 |
| Mean number of "unstable" bits (agreement < 0.8) | 31.0 |
| Hamming threshold (mean; range) | 17.45; 12.72–24.22 |
| FAR | 0.4906 |
| FRR | 0.6522 |
| EER | 0.5710 |
| ROC-AUC | 0.4026 |
| Accuracy | 0.5062 |
| Genuine mean Hamming distance | 18.89 |
| Impostor mean Hamming distance | 16.98 |
| Users with genuine mean Hamming > impostor mean | 37/51 |

![E1 Hamming distribution](../figures/E1_hamming_distribution.png)

**Figure 6.** Hamming-distance distribution for the 31-bit representation.
Genuine attempts are shifted to *higher* distances than impostor attempts,
which is why the AUC is below 0.5.

**Why the template is all ones.** A median threshold with a `>=` rule
guarantees that at least half of the 150 enrolment bits are 1 for every
feature. Each bit's majority is therefore either 1 or an exact 50/50 tie, and
the frozen tie-to-1 rule makes every template bit 1. The template is
mathematically degenerate: Hamming distance reduces to the number of features
below the user's enrolment median. The mean per-bit agreement of 0.5024 and the
fact that all 31 bits are "unstable" at the 0.8 level confirm that this is not
a stable biometric representation.

The below-chance test AUC is also consistent with temporal drift. Genuine
attempts from sessions 5–8 are systematically farther from the sessions 1–3
medians than impostor attempts are. In other words, the representation is
measuring session drift more strongly than user identity. This is a genuine
negative finding, not an implementation error, and it is exactly the kind of
result E1 was designed to surface before E2.

### 5.8 Execution time

**Table 6 — Batch pipeline timing**

| Stage | Seconds |
|---|---:|
| Load dataset | 0.049 |
| Validate dataset | 0.022 |
| Build split manifest | 0.099 |
| Per-user fitting, validation and test scoring (51 users × 4 detectors) | 2.531 |
| Metrics and CSV export | 5.937 |
| Figures | 2.324 |
| **Total wall time** | **10.988** |

The per-user model loop is small; most export time is writing the 520,200-row
raw score file. These are batch experiment timings, not per-authentication
latencies, and no P50/P95 authentication latency is claimed.

---

## 6. Discussion

### 6.1 The behavioral features carry a real signal

All three distance detectors achieved test ROC-AUC near 0.89–0.90. This is well
above chance and shows that the 31 timing features contain information that
separates genuine from impostor attempts even after a temporal gap. The primary
objective of E1 — establishing a behavioral baseline before cryptography — is
therefore met.

### 6.2 The primary model is not automatically the best model

Manhattan achieved the best point estimates for EER (15.27%), AUC (0.900) and
accuracy (89.21%), while Mahalanobis achieved 16.77%, 0.892 and 86.01%.
Mahalanobis is not uniformly superior in this protocol. With 150 enrolment
attempts and 31 features containing 10 exact linear dependencies, covariance
estimation is difficult; the fixed ridge stabilises the computation but does not
guarantee the best discrimination. The simpler Manhattan detector is a strong
baseline and should be retained in E2 comparisons. The overlapping bootstrap
intervals mean the ranking should not be over-interpreted.

### 6.3 Per-user variation dominates the aggregate

The Mahalanobis EER range of 1.00%–43.50% is much larger than the difference
between the three distance models. A single 16.77% average would hide users for
whom the detector is effectively unusable. Any deployment policy needs
per-user calibration, a fallback factor, or a rejection option; reporting only
the mean would be misleading.

### 6.4 Temporal drift is visible and matters

Validation EER was lower than test EER for 34/51 Mahalanobis users, 30/51
Euclidean users and 40/51 Manhattan users. The frozen validation threshold
therefore produced a conservative test operating point: FAR was lower than FRR
for Mahalanobis (13.87% vs 20.29%). This is exactly why the temporal split and
the separation of validation from test were necessary. A random split would
likely have overstated performance.

### 6.5 The first-pass 31-bit quantizer fails

The median/`>=`/majority construction is degenerate under the frozen tie rule,
and the test Hamming AUC is 0.403 — worse than chance. This is the clearest
negative result of E1:

- the all-ones template is a mathematical consequence of using a median
  threshold with `>=` and tie-to-1;
- per-bit agreement is only 0.5024, so the representation is not stable even
  before error correction;
- genuine test attempts drift away from the enrolment medians more than
  impostor attempts do, reversing the intended score direction.

Proceeding directly to BCH/fuzzy reconstruction with this representation would
be unjustified. E2 should first revise the quantizer and re-run the E1
quantization analysis.

### 6.6 Relation to the original CMU study

The original CMU web page reports average EERs of 0.1101 for Mahalanobis,
0.1706 for Euclidean and 0.1529 for Manhattan under its own protocol (first 200
attempts for training, last 200 for testing, five impostor samples per subject).
Those are **published reference values, not results from this run**, and the
protocols differ materially:

- this experiment uses sessions 1–3 (150 attempts) for fitting, session 4 (50)
  for threshold selection and sessions 5–8 (200) for test;
- all 50 other subjects' test attempts are used as impostors, not five per
  subject;
- the covariance is regularised because of the exact `DD = H + UD`
  dependencies.

The Euclidean and Manhattan values are in the same broad range as the original,
while Mahalanobis is worse here. This should be read as a protocol difference,
not a failed replication.

### 6.7 Measured results versus expected observations

The guide's expected qualitative observation was that genuine attempts should
generally score as more similar to the enrolled user than impostor attempts.
This held for Mahalanobis, Euclidean and Manhattan, but **not** for the
quantized Hamming representation. No target accuracy was assumed, and no
expected numeric value was hard-coded. All numbers in this report come from the
single recorded run.

---

## 7. Limitations

1. **Fixed-password benchmark.** The CMU data are 400 attempts at the fixed
   password `.tie5Roanl`, not free-text or continuous typing.
2. **Small, single-site population.** 51 subjects from one university community
   are not a deployment population; no demographic or cross-device analysis was
   performed.
3. **Discrete attempts only.** No wall-clock, session-duration or
   false-accepts-per-hour claim can be made.
4. **Impostor reuse.** Each subject's attempts are reused as impostors for 50
   target users. Per-user metrics are valid, but the pooled 510,000 impostor
   rows are not 510,000 independent impostors.
5. **Validation size.** Only 50 genuine attempts are available per user for
   threshold selection, so FRR resolution is coarser than FAR resolution.
6. **Threshold interpolation.** Thresholds are linearly interpolated between
   observed validation scores; for integer Hamming distances the effective
   cutoff is the floor of the reported threshold.
7. **Model scope.** Only one-class distance detectors were evaluated. No
   One-Class SVM, neural model, feature selection or hyperparameter search was
   performed.
8. **Covariance regularisation.** The fixed relative ridge (`1e-3`) was chosen
   for numerical stability; no sensitivity sweep was run.
9. **Quantizer degeneracy.** The 31-bit representation is not usable as-is.
   The Hamming results are a negative baseline, not the performance of a
   working fuzzy extractor.
10. **No cryptographic components.** Fuzzy reconstruction, helper data, BCH,
    ZKP, ML-KEM and ML-DSA are outside E1. These results must not be presented
    as full QPriv-ZTA accuracy.
11. **Timing scope.** The reported time is batch CPU wall-clock time, not
    per-authentication latency; no warm-up, P50/P95 or network effects were
    measured.
12. **Descriptive test EER.** Test EER is computed from the test ROC as a
    ranking summary. The deployed threshold is validation-only; no test-tuned
    threshold was used for the reported FAR/FRR.

---

## 8. Conclusion and implications for E2

E1 established a reproducible behavioral baseline on the CMU benchmark:

- regularised Mahalanobis: **EER 16.77%, AUC 0.892**;
- Euclidean: **EER 16.40%, AUC 0.890**;
- Manhattan: **EER 15.27%, AUC 0.900**;
- per-user Mahalanobis EER ranged from **1.00% to 43.50%**.

The features contain genuine discriminative information, but the aggregate
performance is modest and highly user-dependent. Temporal drift raises test
error relative to validation, and the validation-frozen threshold produces
asymmetric test FAR/FRR. These are important constraints for the rest of the
QPriv-ZTA evaluation.

The 31-bit median/majority quantizer, as frozen in the guide's first-pass
design, is **not viable**: it produces an all-ones template for every user,
has 0.5024 mean bit agreement, and yields test EER 57.10% with AUC 0.403.
E2 should not proceed with this representation unchanged.

**Recommended revisions before E2**

1. Replace the median threshold with a rule that does not force a 50/50 bit
   split, or use an odd-sized reference subset for the majority template.
2. Normalise per session or per enrolment block to reduce temporal drift.
3. Consider within-user robust thresholds (e.g. median ± k·MAD) rather than a
   single median.
4. Re-check per-bit stability on validation before applying BCH or helper data.
5. Report the quantizer's bit-error rate and Hamming EER alongside the fuzzy
   reconstruction results, so that correction performance is not confused with
   representation quality.

These conclusions are limited to the measured fixed-password benchmark and do
not establish continuous real-time authentication or full QPriv-ZTA accuracy.

---

## Appendix A — Frozen configuration (key values)

| Item | Value |
|---|---|
| Seed | 20241202 |
| Enrolment sessions | 1, 2, 3 |
| Validation session | 4 |
| Test sessions | 5, 6, 7, 8 |
| Feature count | 31 (`H.*`, `DD.*`, `UD.*`) |
| Metadata excluded | `subject`, `sessionIndex`, `rep` |
| Mahalanobis covariance | Empirical + relative-trace ridge, `1e-3` |
| Mahalanobis `ddof` | 1 |
| Euclidean/Manhattan scaling | Enrolment-only z-score, `ddof=1`, std floor `1e-12` |
| Threshold method | Validation EER interpolation |
| Acceptance rule | `distance <= threshold` |
| Quantizer threshold | Enrolment median per feature |
| Bit rule | `value >= threshold -> 1`, else 0 |
| Template rule | Bitwise majority; exact tie -> 1 |
| Bootstrap | 2,000 user-level resamples, 95% percentile CI |
| ROC grid | 501 points |
| DET display range | 0.001–0.999 |

## Appendix B — Tests and reproduction

```bash
cd qpriv-zta-experiments
python -m pytest -q
python -m src.run_e1
```

Final test result:

```text
68 passed
```

Test coverage includes:

- dataset file, schema, subject/session/repetition counts and official hashes;
- missing-value, non-finite-value and duplicate-key detection;
- exact session-to-split mapping, manifest completeness and disjointness;
- leakage prevention for scalers, covariance, quantizer thresholds and
  templates;
- feature extraction excluding metadata;
- Mahalanobis/Euclidean/Manhattan known-distance checks;
- quantizer bit rule, majority template, tie-breaking and Hamming distance;
- threshold selection, FAR/FRR, EER, ROC-AUC and bootstrap intervals.

## Appendix C — Output inventory

| File | Description |
|---|---|
| `configs/split_manifest.csv` | 20,400-row pseudonymous split manifest |
| `configs/subject_pseudonym_map.csv` | local subject-to-pseudonym mapping |
| `results/raw/E1_scores.csv` | 520,200 test rows with four distances, thresholds and accept decisions |
| `results/processed/E1_user_metrics.csv` | 204 rows (51 users × 4 models) of per-user metrics |
| `results/processed/E1_aggregate_metrics.csv` | macro aggregates and bootstrap intervals |
| `results/E1_summary.json` | run metadata, dataset/split, configuration, environment, aggregates, timings, quantization finding |
| `logs/E1_20261202T184428Z_e96c2c.log` | full run log |
| `logs/E1_environment.json` | OS, CPU, RAM and package versions |
| `logs/E1_timings.csv` | stage timings |
| `figures/E1_roc_curve.png` | ROC curves |
| `figures/E1_det_curve.png` | DET curves |
| `figures/E1_score_distribution.png` | genuine vs impostor Mahalanobis distribution |
| `figures/E1_far_frr_comparison.png` | FAR/FRR comparison |
| `figures/E1_per_user_eer.png` | per-user EER |
| `figures/E1_hamming_distribution.png` | Hamming-distance distribution |

## Integrity statement

- All numeric results in this report were measured by the recorded run; no
  expected accuracy value was hard-coded.
- No test data were used to fit a scaler, covariance, quantizer threshold or
  template, or to select the acceptance threshold.
- No trial was silently removed, imputed or clipped. Invalid data raise an
  error.
- Test sessions 5–8 were scored once, after validation thresholds were frozen.
- Subject identifiers in result files are pseudonymous (`U***`); the mapping
  stays in `configs/`.
- No raw keystroke traces or private biometric records are exported; the raw
  result CSV contains derived distances and accept decisions only.
- The reported numbers are a classifier/matcher baseline, not full QPriv-ZTA
  authentication accuracy, and they do not demonstrate continuous real-time
  authentication.
