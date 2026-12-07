# QPriv-ZTA Experiment E3 — Entropy Estimation

**Run id:** `E3_20261204T134218Z_6158b7`  
**Timestamp (UTC):** 2026-12-04T13:42:18.158534+00:00  
**Config:** `configs/config_e3.yaml`  
**Config SHA-256:** `796280684392afe0d88bba40dd9cd0697ccbd227619f165b81e1ce8351e1ffbc`  
**Git commit:** `30d18f33e3b06e5f0e37b767ef79e19c7b6c89af`  
**Dataset:** `data/raw/DSL-StrongPasswordData.csv`  
**Dataset SHA-256:** `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33`  

## Verdict in brief

The frozen E1 31-bit representation does **not** carry 31 bits of behavioural entropy, and it cannot be used as a cryptographic secret on its own. The measured per-bit marginal min-entropies are small, the 31-bit words are strongly sample-limited, all 51 enrolled templates collapse to the same all-ones word, and exact-word guessing from auxiliary users succeeds at rates that must be reported rather than assumed away. A device-held secret (or equivalent helper data) remains necessary.

- Test attempts: **10,200** from **51** users (200 per user).
- Mean per-bit marginal min-entropy: **0.468 bits/bit** (95% user-bootstrap CI [0.444, 0.492]).
- Descriptive sum of the 31 marginal min-entropies: **14.493 bits**. This is **not** joint entropy.
- Per-user plug-in joint Shannon entropy: **7.609 bits** (95% CI [7.595, 7.621]); the 200-attempt sample ceiling is log2(200) = 7.644 bits.
- Pooled plug-in joint Shannon entropy: **13.231 bits** over 10,200 attempts, with **9,822** distinct words.
- Enrolled templates: **1 distinct word** across 51 users; all templates are all-ones. Template plug-in joint entropy = 0.000 bits.
- Baseline auxiliary-data guessing (S0) at budget 1,000: **1.14%** of fresh test attempts exactly recovered (pooled 116/10,200).
- Exposed-template sensitivity (S3) at budget 1,000: **0.08%** of fresh attempts exactly recovered.

Every number below is measured from the frozen dataset. The report does not assert a formal entropy lower bound: the sample cannot establish one for a 2^31-valued source.

## 1. What was implemented

E3 reuses the frozen E1 dataset, temporal split and 31-bit quantizer without refitting thresholds on validation or test data. The new code adds estimators and attacker models under `src/entropy/`:

- `marginal_entropy.py` — binary marginal min-entropy, Shannon entropy, Wilson intervals and conservative min-entropy intervals.
- `joint_entropy.py` — integer word encoding, plug-in/Miller-Madow/Chao-Shen joint Shannon estimates, plug-in joint min-entropy, coverage, and a clearly labelled support-conditional bootstrap.
- `dependence.py` — Pearson correlation, pairwise mutual information, Chow-Liu trees, Fisher averaging across users, feature correlation, numerical rank and temporal repeat diagnostics.
- `guessing_model.py` — independent-bit, Chow-Liu and uniform-random candidate generators with exact best-first ranking, plus budgeted success and guessing-bound calculations.
- `side_information.py` — documented S0–S3 threat models and explicit metadata/sensitivity separation.
- `pipeline.py` — end-to-end measurement functions and per-user bootstrap aggregation.
- `src/experiments/run_e3.py` — configuration, integrity, exports, figures, test execution and run record.

The primary representation is the frozen E1 rule: per-feature enrolment median, `value >= threshold` → 1, bitwise-majority template with an exact tie → 1 (`median_ge_tie1`). No diagnostic quantizer is silently substituted. The validation split is measured but is not used to choose thresholds, estimators or attacker budgets.

## 2. Dataset, split and sample counts

| Item | Value |
|---|---|
| Users | 51 |
| Features / bits | 31 |
| Enrolment attempts | 7,650 |
| Validation attempts | 2,550 |
| Test attempts | 10,200 |
| Rows per user (enrolment/validation/test) | 150 / 50 / 200 |
| Sessions (enrolment) | 1–3 |
| Sessions (validation) | 4 |
| Sessions (test) | 5–8 |
| Dataset MD5 | `470235f96568f28f9ea0da62234ec857` |
| Dataset SHA-256 | `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33` |

`subject`, `sessionIndex` and `rep` are never used as biometric features. They are used only for splitting, ordering and traceable pseudonymous attempt identifiers.

## 3. Per-bit marginal entropy

For a binary bit with empirical P(bit=1)=p, marginal min-entropy is `-log2(max(p, 1-p))`. The table reports pooled test attempts and the mean of the 51 user-level estimates. The user interval is a percentile bootstrap over users.

| Bit | Feature | Pooled P(1) | Pooled H_min | Mean user H_min | 95% CI | Min user | Max user | Users <0.1 |
|---|---|---|---|---|---|---|---|---|
| 0 | `H.period` | 0.528 | 0.922 | 0.549 | [0.464, 0.628] | 0.066 | 1.000 | 2 |
| 1 | `DD.period.t` | 0.221 | 0.360 | 0.360 | [0.309, 0.414] | 0.044 | 0.957 | 1 |
| 2 | `UD.period.t` | 0.223 | 0.363 | 0.371 | [0.312, 0.427] | 0.059 | 0.876 | 2 |
| 3 | `H.t` | 0.595 | 0.750 | 0.511 | [0.443, 0.574] | 0.014 | 1.000 | 1 |
| 4 | `DD.t.i` | 0.453 | 0.870 | 0.535 | [0.463, 0.608] | 0.022 | 0.971 | 1 |
| 5 | `UD.t.i` | 0.406 | 0.752 | 0.534 | [0.457, 0.613] | 0.022 | 1.000 | 1 |
| 6 | `H.i` | 0.591 | 0.758 | 0.535 | [0.466, 0.602] | 0.066 | 0.943 | 1 |
| 7 | `DD.i.e` | 0.349 | 0.619 | 0.504 | [0.428, 0.580] | 0.014 | 0.986 | 4 |
| 8 | `UD.i.e` | 0.305 | 0.525 | 0.449 | [0.379, 0.519] | 0.014 | 0.889 | 4 |
| 9 | `H.e` | 0.576 | 0.795 | 0.539 | [0.467, 0.613] | 0.059 | 0.986 | 2 |
| 10 | `DD.e.five` | 0.149 | 0.233 | 0.239 | [0.196, 0.288] | 0.037 | 0.849 | 12 |
| 11 | `UD.e.five` | 0.146 | 0.228 | 0.236 | [0.190, 0.287] | 0.029 | 0.902 | 13 |
| 12 | `H.five` | 0.543 | 0.881 | 0.574 | [0.496, 0.651] | 0.037 | 0.971 | 2 |
| 13 | `DD.five.Shift.r` | 0.217 | 0.353 | 0.363 | [0.299, 0.430] | 0.000 | 0.916 | 6 |
| 14 | `UD.five.Shift.r` | 0.211 | 0.343 | 0.353 | [0.293, 0.418] | 0.014 | 0.943 | 6 |
| 15 | `H.Shift.r` | 0.600 | 0.736 | 0.576 | [0.510, 0.644] | 0.022 | 0.986 | 2 |
| 16 | `DD.Shift.r.o` | 0.346 | 0.612 | 0.512 | [0.444, 0.578] | 0.059 | 0.986 | 2 |
| 17 | `UD.Shift.r.o` | 0.306 | 0.528 | 0.466 | [0.408, 0.526] | 0.066 | 0.943 | 3 |
| 18 | `H.o` | 0.606 | 0.723 | 0.553 | [0.473, 0.629] | 0.059 | 0.986 | 3 |
| 19 | `DD.o.a` | 0.424 | 0.795 | 0.600 | [0.533, 0.663] | 0.066 | 1.000 | 1 |
| 20 | `UD.o.a` | 0.379 | 0.686 | 0.517 | [0.446, 0.594] | 0.066 | 0.986 | 2 |
| 21 | `H.a` | 0.580 | 0.786 | 0.557 | [0.498, 0.621] | 0.168 | 0.971 | 0 |
| 22 | `DD.a.n` | 0.317 | 0.549 | 0.480 | [0.411, 0.554] | 0.014 | 0.957 | 4 |
| 23 | `UD.a.n` | 0.281 | 0.476 | 0.435 | [0.363, 0.508] | 0.029 | 0.971 | 7 |
| 24 | `H.n` | 0.660 | 0.599 | 0.497 | [0.427, 0.563] | 0.037 | 0.986 | 2 |
| 25 | `DD.n.l` | 0.261 | 0.437 | 0.445 | [0.369, 0.528] | 0.029 | 0.986 | 4 |
| 26 | `UD.n.l` | 0.210 | 0.341 | 0.362 | [0.290, 0.439] | 0.014 | 0.971 | 6 |
| 27 | `H.l` | 0.606 | 0.721 | 0.484 | [0.417, 0.550] | 0.000 | 0.971 | 1 |
| 28 | `DD.l.Return` | 0.269 | 0.453 | 0.435 | [0.359, 0.512] | 0.059 | 1.000 | 3 |
| 29 | `UD.l.Return` | 0.232 | 0.381 | 0.383 | [0.319, 0.451] | 0.066 | 0.957 | 5 |
| 30 | `H.Return` | 0.518 | 0.949 | 0.540 | [0.474, 0.602] | 0.051 | 0.986 | 1 |

## 4. Joint entropy and estimator limits

The 31-bit word space contains `2^31` values. A user contributes only 200 test attempts, so a plug-in joint entropy cannot exceed `log2(200) = 7.644` bits, and the pooled 10,200 attempts cannot exceed `log2(10200) = 13.316` bits. These are sample ceilings, not source properties. Miller-Madow and Chao-Shen correct part of the finite-sample bias but still cannot observe unseen words.

| Pooled split | n | Distinct | Coverage | Plug-in H | Miller-Madow | Chao-Shen | Plug-in H_min | ΣH marginal (upper bound) | ΣH_min marginal (descriptive) |
|---|---|---|---|---|---|---|---|---|---|
| enrolment | 7650 | 7633 | 0.004 | 12.897 | 12.901 | 12.901 | 11.316 | 30.999 | 30.790 |
| validation | 2550 | 2542 | 0.006 | 11.310 | 11.316 | 11.316 | 10.316 | 29.211 | 21.968 |
| test | 10200 | 9822 | 0.065 | 13.231 | 13.316 | 13.316 | 9.509 | 27.468 | 18.524 |

| Per-user test metric | Mean | 95% user-bootstrap CI |
|---|---|---|
| Distinct words per user | 196.882 | [195.784, 197.863] |
| Coverage | 0.028 | [0.020, 0.037] |
| Plug-in joint Shannon | 7.609 | [7.595, 7.621] |
| Miller-Madow joint Shannon | 7.644 | [7.644, 7.644] |
| Chao-Shen joint Shannon | 7.644 | [7.644, 7.644] |
| Plug-in joint min-entropy | 6.632 | [6.442, 6.820] |
| Σ marginal Shannon (valid upper bound) | 23.654 | [22.976, 24.289] |
| Σ marginal min-entropy (descriptive only) | 14.493 | [13.765, 15.238] |

**Estimator limits.** The plug-in values in the table are not lower bounds on the underlying source. The pooled plug-in value is dominated by the number of distinct observed words; the per-user value is capped near `log2(200)`. The sum of marginal Shannon entropies is a valid *upper* bound on joint Shannon entropy. The sum of marginal min-entropies is reported only as a descriptive per-bit total and is **not** a joint min-entropy.

The 51 enrolled templates are a separate measurement: **1 distinct word**, plug-in joint Shannon 0.000 bits, plug-in joint min-entropy 0.000 bits. This is template degeneracy, not evidence of a strong cross-user secret.

## 5. Correlation and dependence

| Diagnostic | Value |
|---|---|
| Mean absolute within-user bit correlation (Pearson) | 0.076 |
| Maximum absolute within-user bit correlation | 0.991 |
| Within-user bit pairs, absolute r ≥ 0.95 | 3 / 465 |
| Mean absolute pooled bit correlation | 0.089 |
| Maximum absolute pooled bit correlation | 0.883 |
| Mean pairwise mutual information (bits) | 0.022 |
| Maximum pairwise mutual information (bits) | 0.487 |
| Sum of pairwise mutual information (bits) | 10.029 |
| Sum of pooled marginal Shannon entropies (bits) | 27.468 |
| Mean absolute within-user feature correlation (Spearman) | 0.126 |
| Maximum absolute within-user feature correlation | 0.964 |
| Within-user feature pairs, absolute r ≥ 0.95 | 1 / 465 |
| Exact linear identities DD = H + UD | 10 |
| Max absolute DD − H − UD residual | 0.000000 |
| Numerical rank, raw 31-feature matrix | 21 |
| Numerical rank, user-centred feature matrix | 21 |
| Condition number, user-centred feature matrix | 17376973486341108.00 |

Strongest mean within-user bit pairs:

| Bit i | Bit j | Feature i | Feature j | Pearson r | Mutual information |
|---|---|---|---|---|---|
| 13 | 14 | `DD.five.Shift.r` | `UD.five.Shift.r` | 0.991 | 0.487 |
| 10 | 11 | `DD.e.five` | `UD.e.five` | 0.976 | 0.407 |
| 28 | 29 | `DD.l.Return` | `UD.l.Return` | 0.968 | 0.387 |
| 7 | 8 | `DD.i.e` | `UD.i.e` | 0.931 | 0.330 |
| 4 | 5 | `DD.t.i` | `UD.t.i` | 0.923 | 0.329 |

The feature matrix contains ten exact linear identities (`DD = H + UD`). This is a property of the DSL timing definitions, not behavioural dependence discovered by E3. It means the raw 31-dimensional feature vector has numerical rank 21, and any joint entropy statement must account for that redundancy.

## 6. Session stability

| Test session | Mean bit agreement with template (95% CI) | Mean Hamming to template (95% CI) | Mean P(1) |
|---|---|---|---|
| 5 | 0.396 [0.371, 0.419] | 18.735 [18.020, 19.493] | 0.396 |
| 6 | 0.398 [0.373, 0.422] | 18.662 [17.921, 19.450] | 0.398 |
| 7 | 0.384 [0.357, 0.410] | 19.106 [18.285, 19.924] | 0.384 |
| 8 | 0.385 [0.353, 0.416] | 19.062 [18.107, 20.042] | 0.385 |

Across sessions the user-averaged agreement changes by 0.014 and the Hamming distance by 0.444. The absolute level matters more than the spread: agreement tracks the mean P(1) of the held-out bits rather than exceeding it, and the distance is far from zero because the enrolled template is all ones while held-out attempts are mostly zeros. The template is stable but not discriminative.

Temporal repeat diagnostics on test: consecutive exact-word match 0.11%, copy-previous-attempt bit accuracy 71.44%, mean consecutive Hamming 8.853 bits.

## 7. Practical guessing results

The attacker fits a candidate-ranking model on the other 50 users' **enrolment** attempts and never on the target user's test attempts. Budgets are experimental settings, not claimed security levels. `success` means exact recovery of the full 31-bit word. Confidence is the model probability of the recovered word; the guessing bound is `log2(budget / pooled success)` and is an **upper bound**, not an entropy estimate.

### Fresh test attempts

| Scenario | Budget | Successes / attempts | Pooled success | Mean user success [95% CI] | Word found rate | Top-1 rate | Mean rank if found | Guessing upper bound (bits) |
|---|---|---|---|---|---|---|---|---|
| Uniform random baseline | 10 | 0/10,200 | 0.00% | 0.00% [0.00%, 0.00%] | 0.00% | 0.00% | n/a | n/a |
| Uniform random baseline | 100 | 0/10,200 | 0.00% | 0.00% [0.00%, 0.00%] | 0.00% | 0.00% | n/a | n/a |
| Uniform random baseline | 1000 | 0/10,200 | 0.00% | 0.00% [0.00%, 0.00%] | 0.00% | 0.00% | n/a | n/a |
| Uniform random baseline | 10000 | 0/10,200 | 0.00% | 0.00% [0.00%, 0.00%] | 0.00% | 0.00% | n/a | n/a |
| S0 auxiliary users only (baseline) | 10 | 3/10,200 | 0.03% | 0.03% [0.00%, 0.07%] | 4.28% | 0.01% | 4015.0 | 15.05 |
| S0 auxiliary users only (baseline) | 100 | 27/10,200 | 0.26% | 0.26% [0.11%, 0.53%] | 4.28% | 0.01% | 4015.0 | 15.21 |
| S0 auxiliary users only (baseline) | 1000 | 116/10,200 | 1.14% | 1.14% [0.68%, 1.75%] | 4.28% | 0.01% | 4015.0 | 16.42 |
| S0 auxiliary users only (baseline) | 10000 | 437/10,200 | 4.28% | 4.28% [3.10%, 5.68%] | 4.28% | 0.01% | 4015.0 | 17.83 |
| S1 target thresholds public | 10 | 5/10,200 | 0.05% | 0.05% [0.00%, 0.14%] | 1.66% | 0.03% | 4402.1 | 14.32 |
| S1 target thresholds public | 100 | 21/10,200 | 0.21% | 0.21% [0.03%, 0.50%] | 1.66% | 0.03% | 4402.1 | 15.57 |
| S1 target thresholds public | 1000 | 69/10,200 | 0.68% | 0.68% [0.13%, 1.54%] | 1.66% | 0.03% | 4402.1 | 17.17 |
| S1 target thresholds public | 10000 | 169/10,200 | 1.66% | 1.66% [0.43%, 3.39%] | 1.66% | 0.03% | 4402.1 | 19.20 |
| S2 feature schema known | 10 | 2/10,200 | 0.02% | 0.02% [0.00%, 0.05%] | 0.12% | 0.01% | 2124.4 | 15.64 |
| S2 feature schema known | 100 | 2/10,200 | 0.02% | 0.02% [0.00%, 0.05%] | 0.12% | 0.01% | 2124.4 | 18.96 |
| S2 feature schema known | 1000 | 6/10,200 | 0.06% | 0.06% [0.01%, 0.13%] | 0.12% | 0.01% | 2124.4 | 20.70 |
| S2 feature schema known | 10000 | 12/10,200 | 0.12% | 0.12% [0.03%, 0.24%] | 0.12% | 0.01% | 2124.4 | 23.02 |
| S3 enrolled template exposed | 10 | 2/10,200 | 0.02% | 0.02% [0.00%, 0.05%] | 0.10% | 0.01% | 2010.8 | 15.64 |
| S3 enrolled template exposed | 100 | 4/10,200 | 0.04% | 0.04% [0.00%, 0.11%] | 0.10% | 0.01% | 2010.8 | 17.96 |
| S3 enrolled template exposed | 1000 | 8/10,200 | 0.08% | 0.08% [0.01%, 0.17%] | 0.10% | 0.01% | 2010.8 | 20.28 |
| S3 enrolled template exposed | 10000 | 10/10,200 | 0.10% | 0.10% [0.01%, 0.21%] | 0.10% | 0.01% | 2010.8 | 23.28 |

### Enrolled templates

| Scenario | Budget | Successes / attempts | Pooled success | Mean user success [95% CI] | Word found rate | Top-1 rate | Mean rank if found | Guessing upper bound (bits) |
|---|---|---|---|---|---|---|---|---|
| Uniform random baseline | 10 | 0/51 | 0.00% | 0.00% [0.00%, 0.00%] | 0.00% | 0.00% | n/a | n/a |
| Uniform random baseline | 100 | 0/51 | 0.00% | 0.00% [0.00%, 0.00%] | 0.00% | 0.00% | n/a | n/a |
| Uniform random baseline | 1000 | 0/51 | 0.00% | 0.00% [0.00%, 0.00%] | 0.00% | 0.00% | n/a | n/a |
| Uniform random baseline | 10000 | 0/51 | 0.00% | 0.00% [0.00%, 0.00%] | 0.00% | 0.00% | n/a | n/a |
| S0 auxiliary users only (baseline) | 10 | 51/51 | 100.00% | 100.00% [100.00%, 100.00%] | 100.00% | 100.00% | 1.0 | 3.32 |
| S0 auxiliary users only (baseline) | 100 | 51/51 | 100.00% | 100.00% [100.00%, 100.00%] | 100.00% | 100.00% | 1.0 | 6.64 |
| S0 auxiliary users only (baseline) | 1000 | 51/51 | 100.00% | 100.00% [100.00%, 100.00%] | 100.00% | 100.00% | 1.0 | 9.97 |
| S0 auxiliary users only (baseline) | 10000 | 51/51 | 100.00% | 100.00% [100.00%, 100.00%] | 100.00% | 100.00% | 1.0 | 13.29 |
| S1 target thresholds public | 10 | 0/51 | 0.00% | 0.00% [0.00%, 0.00%] | 5.88% | 0.00% | 176.3 | n/a |
| S1 target thresholds public | 100 | 2/51 | 3.92% | 3.92% [0.00%, 9.80%] | 5.88% | 0.00% | 176.3 | 11.32 |
| S1 target thresholds public | 1000 | 3/51 | 5.88% | 5.88% [0.00%, 13.73%] | 5.88% | 0.00% | 176.3 | 14.05 |
| S1 target thresholds public | 10000 | 3/51 | 5.88% | 5.88% [0.00%, 13.73%] | 5.88% | 0.00% | 176.3 | 17.38 |
| S2 feature schema known | 10 | 51/51 | 100.00% | 100.00% [100.00%, 100.00%] | 100.00% | 100.00% | 1.0 | 3.32 |
| S2 feature schema known | 100 | 51/51 | 100.00% | 100.00% [100.00%, 100.00%] | 100.00% | 100.00% | 1.0 | 6.64 |
| S2 feature schema known | 1000 | 51/51 | 100.00% | 100.00% [100.00%, 100.00%] | 100.00% | 100.00% | 1.0 | 9.97 |
| S2 feature schema known | 10000 | 51/51 | 100.00% | 100.00% [100.00%, 100.00%] | 100.00% | 100.00% | 1.0 | 13.29 |

The template result is the clearest failure mode: baseline S0 recovers the enrolled template at rank 1 for 100.00% of users because every user's template is the same all-ones word. That is **template degeneracy**, not a successful impersonation of a distinctive biometric secret. The fresh-attempt result is the relevant one for authentication.

## 8. Side-information comparison

S0 is the baseline threat model: auxiliary users' enrolment words plus the public algorithm and feature schema, with no target-specific value. S1 adds the target's public quantizer thresholds and re-quantizes auxiliary raw timings. S2 adds only the declared H/DD/UD feature schema and shrinks per-bit probabilities towards their feature-family mean. S3 is a sensitivity analysis in which the server-stored enrolled template is exposed; it is outside the baseline and overlaps the helper-data questions reserved for E4.

| Budget | S0 baseline | S1 public thresholds | S2 feature schema | S3 exposed template | Random |
|---|---|---|---|---|---|
| 10 | 0.03% | 0.05% | 0.02% | 0.02% | 0.00% |
| 100 | 0.26% | 0.21% | 0.02% | 0.04% | 0.00% |
| 1000 | 1.14% | 0.68% | 0.06% | 0.08% | 0.00% |
| 10000 | 4.28% | 1.66% | 0.12% | 0.10% | 0.00% |

| Budget | Δ S1 vs S0 | Δ S2 vs S0 | Δ S3 vs S0 |
|---|---|---|---|
| 1000 | -0.0046 | -0.0108 | -0.0106 |
| 10000 | -0.0263 | -0.0417 | -0.0419 |

The deltas are changes in mean user exact-match rate. A small or negative delta is a measured result, not an argument that the side information is harmless in every deployment; it only bounds the effect of this particular auxiliary model on this dataset. S1 and S3 are explicit sensitivities and must not be presented as baseline attacker capabilities.

## 9. Per-user variation

| Quantity | Min / median / max across users |
|---|---|
| Mean marginal min-entropy (test) | 0.301 / 0.464 / 0.689 |
| Σ marginal min-entropy, descriptive (test) | 9.338 / 14.386 / 21.374 |
| Plug-in joint Shannon (test) | 7.397 / 7.634 / 7.644 |
| Distinct words per 200 test attempts | 183.0 / 199.0 / 200.0 |
| Exact template match rate (test) | 0.000 / 0.000 / 0.005 |
| Mean Hamming to template (test) | 13.84 / 18.34 / 24.43 |
| S0 attempt success rate at budget 1,000 | 0.000 / 0.005 / 0.120 |

At budget 1,000 the S0 attacker recovers zero words for **21 of 51 users**, and at least 10% of attempts for **1 user**. Per-user heterogeneity is therefore real, but it does not rescue the population claim: a secret must hold for every user, not only for the easiest ones.

## 10. Suitability as a cryptographic secret

**Not suitable as a standalone cryptographic secret.** The measured per-bit mean marginal min-entropy is 0.468 bits; the 31-bit word has at most 31 bits of entropy by construction; the per-user joint estimates are sample-limited; and all enrolled templates are identical. The 256-bit hash used downstream cannot create behavioural entropy. Hashing a low-entropy or degenerate word produces a longer string with the same underlying uncertainty; it does not turn a 31-bit representation into a 256-bit secret.

The practical guessing results reinforce the point. Even a baseline attacker with only auxiliary users' enrolment data recovers a non-zero fraction of exact test words within the frozen budgets, and the template-exposure sensitivity recovers the template itself at rank 1 for every user because of degeneracy. These are empirical results from this dataset and representation, not a universal bound for all keystroke biometrics.

Claims that are **not** supported by E3 and must not be made:

- that the sum of the 31 marginal min-entropies is the joint min-entropy;
- that a 31-bit representation contains 31 bits of entropy;
- that a 256-bit hash creates 256 bits of behavioural entropy;
- that the plug-in joint estimate is a formal lower bound;
- that the all-ones enrolled template is evidence of strong biometric stability;
- that side-information sensitivities S1–S3 are baseline attacker capabilities;
- that E3's entropy estimates validate or invalidate E1's authentication accuracy.

## 11. Why a device secret remains necessary

The behavioural word is low-entropy, sample-dependent and degenerate under the frozen quantizer. It cannot supply the sole secret in a zero-trust authentication protocol. A device-held secret is required to provide the missing entropy, bind the authentication attempt to a specific device, and prevent an attacker who knows the public feature schema and has auxiliary users' data from guessing or reconstructing the stored word. Fuzzy extraction or helper data can correct behavioural noise only if the underlying word has enough entropy to begin with; E2 already found that the frozen representation does not support defensible reconstruction, and E3 now shows why at the entropy level.

## 12. Output files

| Artifact | Path | SHA-256 prefix |
|---|---|---|
| raw_bit_distributions | `results/raw/E3_bit_distributions.csv` | `1762113ba5a77888` |
| raw_guessing_scores | `results/raw/E3_guessing_scores.csv` | `648254df73e2facf` |
| bit_correlation_matrix | `results/raw/E3_bit_correlation_matrix.csv` | `f77ffc9440a7f982` |
| feature_correlation_matrix | `results/raw/E3_feature_correlation_matrix.csv` | `dda44b5dc1f5122f` |
| per_bit_entropy | `results/processed/E3_per_bit_entropy.csv` | `0339816dc002f6d9` |
| user_entropy | `results/processed/E3_user_entropy.csv` | `b839b6180a3ebace` |
| joint_entropy | `results/processed/E3_joint_entropy.csv` | `7050935eab73c59d` |
| conditional_entropy | `results/processed/E3_conditional_entropy.csv` | `e2111d64183f32ca` |
| guessing_summary | `results/processed/E3_guessing_summary.csv` | `ce4d96597272bc03` |
| aggregate_metrics | `results/processed/E3_aggregate_metrics.csv` | `3ea58c71d8f9ecc1` |
| session_stability | `results/processed/E3_session_stability.csv` | `a4b163f85687ed5e` |
| session_summary | `results/processed/E3_session_summary.csv` | `abf111c2d075dbde` |
| per_bit_entropy | `figures/E3_per_bit_entropy.png` | `486322527eefb121` |
| joint_entropy_distribution | `figures/E3_joint_entropy_distribution.png` | `11cbec9919b7a644` |
| bit_correlation | `figures/E3_bit_correlation.png` | `e92161ae879634de` |
| session_stability | `figures/E3_session_stability.png` | `510945056476e7c3` |
| guessing_success | `figures/E3_guessing_success.png` | `9538734ded3f9b1c` |
| side_information | `figures/E3_side_information.png` | `cb0be40b5e1b761e` |
| summary | `results/E3_summary.json` |  |
| report | `results/E3_report.md` |  |
| execution log | `logs/E3_execution.log` |  |
| test log | `logs/E3_tests.log` |  |

Raw traces and 31-bit words are **not** exported. The raw CSVs contain derived per-bit probabilities, ranks and success flags, not timing traces or bit-strings.

## 13. Tests, integrity and reproducibility

| Test suite check | Value |
|---|---|
| Command | `C:\Users\KARTIK\AppData\Local\Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0\python.exe -m pytest tests -q` |
| Return code | 0 |
| Passed | 165 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 0 |
| Summary line | `165 passed in 18.21s` |
| Log | `logs/E3_tests.log` |

| Integrity check | Result |
|---|---|
| Frozen E1/E2 files checked | 36 |
| Frozen E1/E2 files unchanged | True |
| Changed files | none |
| Dataset SHA-256 before | `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33` |
| Dataset SHA-256 after | `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33` |
| Dataset unchanged | True |
| Raw traces exported | False |
| Bit-strings exported | False |

Bootstrap method: percentile bootstrap over users, 2000 resamples, 0.95 confidence, seed 20241202. Joint-word bootstrap uses 2000 resamples and is conditional on the observed word support. The bootstrap unit is the user, not the attempt.

Reproduce the run from the project root:

```powershell
python -m pytest tests -q
python -m src.experiments.run_e3 --config configs/config_e3.yaml
```

The run is deterministic given the frozen data, frozen split and configured seeds. The run id and timestamps change between executions; measured values should not.
