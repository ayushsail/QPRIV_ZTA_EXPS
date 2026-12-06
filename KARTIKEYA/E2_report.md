# QPriv-ZTA — Experiment E2: Fuzzy Reconstruction

- **Run ID:** `E2_20261203T101545Z_0ebb53`
- **Started (UTC):** 2026-12-03T10:15:45.609264+00:00
- **Finished (UTC):** 2026-12-03T10:16:13.673446+00:00
- **Git commit:** `30d18f33e3b06e5f0e37b767ef79e19c7b6c89af`
- **Code state:** the commit above is the base repository revision; the E2 modules, configuration and tests were uncommitted when this run was executed. The full source tree is retained in the workspace and the rerun command at the end of this report reproduces the run.
- **Seed:** 20241202
- **Scope:** fuzzy reconstruction only. This experiment does not validate the full QPriv-ZTA framework, ZKP, ML-KEM or ML-DSA.

## 1. Implementation

The frozen E1 behavioural representation is reused without modification: per-feature enrolment median, bit = 1 when `value >= threshold`, and a bitwise-majority template with an exact tie mapped to 1. Code-offset helper data is `P = w XOR c`. A fresh attempt is decoded from `w' XOR P`; success requires the decoder output to equal the enrolled codeword `c` exactly.

Enrolment uses sessions 1-3 only. Validation is session 4. Test is sessions 5-8 and is scored once, after the configuration is frozen on validation. `subject`, `sessionIndex` and `rep` are metadata only and are never biometric features.

## 2. BCH configurations

| Config | n | k | d | t | Generator polynomial |
|---|---:|---:|---:|---:|---|
| `BCH_31_26_t1` | 31 | 26 | 3 | 1 | `x^5 + x^2 + 1` |
| `BCH_31_21_t2` | 31 | 21 | 5 | 2 | `x^10 + x^9 + x^8 + x^6 + x^5 + x^3 + 1` |
| `BCH_31_16_t3` | 31 | 16 | 7 | 3 | `x^15 + x^11 + x^10 + x^9 + x^8 + x^7 + x^5 + x^3 + x^2 + x + 1` |
| `BCH_31_11_t5` | 31 | 11 | 11 | 5 | `x^20 + x^18 + x^17 + x^13 + x^10 + x^9 + x^7 + x^6 + x^4 + x^2 + 1` |
| `BCH_31_6_t7` | 31 | 6 | 15 | 7 | `x^25 + x^24 + x^21 + x^19 + x^18 + x^16 + x^15 + x^14 + x^13 + x^11 + x^9 + x^5 + x^2 + x + 1` |
| `BCH_31_1_t15` | 31 | 1 | 31 | 15 | `x^30 + x^29 + x^28 + x^27 + x^26 + x^25 + x^24 + x^23 + x^22 + x^21 + x^20 + x^19 + x^18 + x^17 + x^16 + x^15 + x^14 + x^13 + x^12 + x^11 + x^10 + x^9 + x^8 + x^7 + x^6 + x^5 + x^4 + x^3 + x^2 + x + 1` |

Codes were constructed with `galois` 0.4.12. `n = 31` is supported natively as primitive binary BCH over GF(2^5); there is no padding, truncation or bit remapping. The sweep covers the supported values `t = 1, 2, 3, 5, 7, 15`; there is no distinct `t = 4` code for `n = 31`, and the `k = 11` code is the `t = 5` code. Full generator and parity-check matrices are recorded in `results/E2_summary.json` under `bch.configurations`. Decoding uses an in-repo syndrome-table bounded-distance decoder, cross-checked against `galois` in the test suite. Success is never inferred from the decoder status; it requires an exact codeword match.

## 3. Validation sweep (selection data only)

| Config | Genuine rate | Impostor rate | Youden J | Gen. Hamming | Imp. Hamming |
|---|---:|---:|---:|---:|---:|
| `BCH_31_26_t1` | 0.08% | 0.40% | -0.0033 | 18.31 | 16.47 |
| `BCH_31_21_t2` | 0.08% | 1.08% | -0.0100 | 18.31 | 16.47 |
| `BCH_31_16_t3` | 0.12% | 2.17% | -0.0205 | 18.31 | 16.47 |
| `BCH_31_11_t5` | 0.55% | 5.41% | -0.0487 | 18.31 | 16.47 |
| `BCH_31_6_t7` | 1.37% | 9.86% | -0.0848 | 18.31 | 16.47 |
| `BCH_31_1_t15` | 27.33% | 43.75% | -0.1642 | 18.31 | 16.47 |

Validation selection rule (pre-registered before scoring test): genuine success >= 80.00% and impostor rate <= 1.00%. If no configuration qualifies, the experiment reports that no defensible configuration exists and freezes the most informative fallback (highest genuine rate, then highest Youden J, then lowest impostor rate, then largest k) for a descriptive test run only.

## 4. Selected configuration and frozen test result

- **Selected:** `BCH_31_1_t15` `[n=31, k=1, d=31, t=15]`
- **Defensible:** NO
- **Rationale:** NO defensible configuration: none met validation genuine >= 0.80 with impostor <= 0.01. The most informative fallback (highest validation genuine success, then highest Youden J, then lowest impostor rate, then largest k) is frozen only for a descriptive test run and is not claimed to be defensible.
- **Genuine reconstruction (macro over users):** 22.25%
- **Impostor reconstruction (macro over users):** 39.57%
- **Youden J (macro):** -0.1733
- **Pooled genuine:** 2,269 / 10,200 (22.25%)
- **Pooled impostor:** 201,822 / 510,000 (39.57%)
- **Decoder failures (genuine / impostor):** 0 / 0
- **Miscorrections (genuine / impostor):** 7,931 / 308,178

**Measured:** the frozen-test rates, Hamming statistics, decoder outcomes and latency above. **Unavailable by design:** test metrics for the five unselected BCH configurations and for the diagnostic quantizer; those were evaluated on validation only to keep the test score a single frozen evaluation.

## 5. Hamming distances

| Population | Mean | Median | SD |
|---|---:|---:|---:|
| Genuine (test) | 18.891 | 19.000 | 4.584 |
| Impostor (test) | 16.979 | 17.000 | 6.304 |

## 6. Latency

Measured per-attempt XOR + bounded-distance decode + exact comparison on 2,040 deterministic samples, after 100 warm-up decodes.
- **Median:** 0.0739 ms
- **P95:** 0.1044 ms
- **Mean:** 0.0786 ms

## 7. Diagnostic quantizer (validation only)

A pre-registered strict comparison (`value > threshold`, majority tie -> 0) was evaluated on validation only to isolate the effect of the E1 equality/tie rule. It was **not** scored on test, so the formal test result remains a single frozen evaluation.

| Config | Genuine rate | Impostor rate |
|---|---:|---:|
| `BCH_31_11_t5` | 5.37% | 8.89% |
| `BCH_31_16_t3` | 0.94% | 3.76% |
| `BCH_31_1_t15` | 73.14% | 56.33% |
| `BCH_31_21_t2` | 0.24% | 2.07% |
| `BCH_31_26_t1` | 0.16% | 0.91% |
| `BCH_31_6_t7` | 15.29% | 15.62% |

## 8. Negative finding and interpretation

The frozen E1 quantizer produces a **constant template** for every user: all 31 bits are 1 under the primary rule, and all 31 bits are 0 under the strict diagnostic. A constant template is not a user-specific biometric representation. Because `w` is constant, `P = w XOR c` reveals `c` up to a fixed public mask. On the frozen test split the genuine mean Hamming distance is 18.89 bits and the impostor mean is 16.98 bits. The genuine mean is farther from the all-ones template than the impostor mean, so there is no usable user-specific signal: the measured test Youden J is -0.1733 (negative).

Consequently the measured reconstruction rates must not be presented as secret recovery or as evidence that fuzzy extraction works. The defensible conclusion is that this representation is unsuitable for code-offset fuzzy reconstruction as frozen in E1.

## 9. Integrity checks

- E1 output files unchanged: **True** (11 files checked)
- Dataset SHA-256 unchanged: **True**
- Exported columns contain no secret/helper/codeword fields: **True**
- Expected attempt counts: **True**
- Pseudonymous identifiers only: **True**
- User-level percentile bootstrap confidence intervals (2000 resamples) are written to `results/processed/E2_aggregate_metrics.csv`.

## 10. Output paths

- raw_scores: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\results\raw\E2_reconstruction_scores.csv`
- user_metrics: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\results\processed\E2_user_metrics.csv`
- parameter_comparison: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\results\processed\E2_parameter_comparison.csv`
- aggregate_metrics: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\results\processed\E2_aggregate_metrics.csv`
- selection_json: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\results\processed\E2_selection.json`
- figures/hamming_distance: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\figures\E2_hamming_distance.png`
- figures/reconstruction_success: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\figures\E2_reconstruction_success.png`
- figures/impostor_reconstruction: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\figures\E2_impostor_reconstruction.png`
- figures/parameter_comparison: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\figures\E2_parameter_comparison.png`
- figures/latency: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\figures\E2_latency.png`
- Log: `C:\Users\KARTIK\research paper\qpriv-zta-experiments\logs\E2_execution.log`

## 11. Limitations and rerun command

- The CMU dataset is fixed-password typing, not continuous free-text authentication.
- Only enrolment-fitted, user-specific thresholds are used; no validation or test data influences thresholds or templates.
- The formal test evaluation covers one frozen configuration. The six-configuration comparison is validation-only.
- BCH decoding is bounded-distance. No claim is made beyond the guaranteed correction radius `t`; uncorrectable and miscorrected attempts are reported separately.
- Bootstrap confidence intervals resample users, not attempts.

```powershell
python -m pytest tests -q
python -m src.experiments.run_e2 --config configs/config_e2.yaml
```
