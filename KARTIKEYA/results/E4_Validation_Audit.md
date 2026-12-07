# E4 — Helper-Data Leakage Validation Audit

**Project:** QPriv-ZTA (QPriv-ZTA: A Privacy-Preserving Behavioral Biometric Continuous Authentication Framework for Zero Trust Architectures Using Post-Quantum Key Establishment)  
**Experiment:** E4 — Helper-Data Leakage  
**Run ID:** `E4_20261204T143438Z_d0341a`  
**Timestamp (UTC):** 2026-12-04T14:34:38.151382+00:00  
**Status:** completed (measured)  
**Config:** `configs/config_e4.yaml` (base `configs/config.yaml`)  
**Config hash (SHA-256):** `7f9e0e3b4c2f...` (see E4_summary.json)  
**Dataset:** `data/raw/DSL-StrongPasswordData.csv` (MD5 `470235f96568f28f9ea0da62234ec857`, SHA-256 `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33`)

> This audit is based on the actual E4 run artifacts. No values were fabricated.

## 1. Scope and integrity controls

- Frozen E1 dataset/split/quantizer and frozen E2 BCH configuration were reused.
- Frozen split: enrolment sessions 1–3 (150 rows/user), validation session 4 (50 rows/user), test sessions 5–8 (200 rows/user). 51 users, 31 timing features.
- No threshold/template/parameter was selected or tuned on validation/test data.
- Attacker models were fitted on auxiliary users' enrolment data only; target test attempts were used for scoring only (`target_test_attempts_used_in_fit = 0`).
- E1/E2/E3 frozen outputs unchanged: **61 files checked, 0 changed**. Dataset unchanged before/after.
- No raw traces, bit strings, templates, codewords, device secrets, commitment values, or reconstructed secrets exported. Forbidden-column guard passed (`forbidden_columns = []`).
- Full pytest suite executed inside run: **177 passed, 0 failed, 0 errors, 0 skipped** (33.47s; log `logs/E4_tests.log`).

## 2. Dependency audit (reported, not silently replaced)

- `13ExperimentsGuide.md`: **NOT FOUND** in repository. E4 followed the task specification and existing E1–E3 conventions.
- Commitment implementation before E4 reference module: repository had no Poseidon/final `C = Poseidon(c||s)` implementation. E4 used a clearly labelled reference commitment:
  - Construction: `sha256_reference_e4`
  - Formula: `SHA-256(domain || len(c) || c_bytes || len(s) || s_bytes)`
  - Domain separator: `QPriv-ZTA-E4-reference-commitment-v1`
  - Status: reference only; results measure verification structure, not Poseidon/final QPriv-ZTA commitment.

## 3. Configuration (frozen / reused)

- Quantizer: `median_ge_tie1` (bit_rule=`ge`, majority_tie=1), 31 bits.
- BCH (reused from E2, not re-selected): `BCH_31_1_t15` (n=31, k=1, d=31, t=15), `defensible=false` (E2: genuine 0.2225, impostor 0.3957, Youden J -0.1733). Negative result preserved.
- Helper data: code-offset `P = w XOR c`; 2 independent enrolment records per user (primary condition), fresh random BCH codeword per record, fresh 32-byte device secret per record. Distinct-codeword sensitivity also evaluated.
- Budgets: 1,2,10,100,1000,10000 (E3-comparable subset 10/100/1000/10000).

## 4. Critical measured precondition (template degeneracy)

- Enrolled templates: **51 users, 31 bits, 1 unique template**.
- `all_templates_all_ones = true` (ones min=max=31, zeros min=max=0).

**Implication:** under the frozen E1 quantizer, every enrolled template is identical. Template-recovery and linkability therefore hit a ceiling across attacker views; E4 cannot show *additional* empirical template leakage from helper data in this pipeline. This is reported as a measured limitation, not hidden.

## 5. Attacker views (separated)

| Scenario | Available information | Secret unavailable | Notes |
|---|---|---|---|
| A | Auxiliary users' enrolment timing words + public algorithm/feature schema/code params. | Target template/attempts/Q/P/C/c/s | Baseline (E3 S0 style). |
| B | A + target public quantizer thresholds Q (sensitivity). | Target attempts/template/P/C/c/s | Q is local in current implementation; not normal server-exposed field. |
| C | Auxiliary data + helper record P (`w XOR c`) + BCH params. | Target attempts/c/s/C | P is public helper data by construction. |
| D | C + commitment C + server metadata (pseudonym, BCH params, quantizer name, record count). | Target attempts/c/s | Normal DB-compromise view; no `s` => commitment not a verification oracle. |
| D_compromised | D + device secret `s` (synthetic/test-account). | Target test attempts used only for scoring | Explicitly stronger compromise; not normal DB-only attacker. |
| E | Two independent helper records per user (P1,P2) + public metadata. | c1,c2,s1,s2,templates,raw traces | Linkability / multiple-enrolment analysis. |

## 6. Measured results (actual)

### 6.1 Guessing / recovery (pooled, test split)

| Scenario | Target | success@1000 (pooled) | 95% CI (user bootstrap) |
|---|---:|---:|---:|
| A | attempt | 0.01137254902 | [0.006862745098, 0.01754901961] |
| A | template | 1.0000 | [1.0000, 1.0000] |
| B | attempt | 0.006764705882 | [0.001078431373, 0.01519852941] |
| B | template | 0.05882352941 | [0.0000, 0.137254902] |
| C | attempt | 0.0007843137255 | [0.00009803921569, 0.001666666667] |
| C | template | 1.0000 | [1.0000, 1.0000] |
| D | attempt | 0.0007843137255 | [0.00009803921569, 0.001666666667] |
| D | template | 1.0000 | [1.0000, 1.0000] |
| D_compromised | attempt | 0.0007843137255 | [0.00009803921569, 0.001666666667] |
| D_compromised | template | 1.0000 | [1.0000, 1.0000] |

**Reading (measured):** Attempt-guessing success@1000 is low overall (0.0114 for A) and does **not** increase when helper/commitment are exposed (C/D/D_compromised = 0.000784). Template recovery is at 1.0 for A/C/D/D_compromised because the frozen representation yields one identical enrolled template (ceiling), not because helper data was needed. Scenario B (public quantizer sensitivity) changes template ranking but does not represent normal server-side exposure.

### 6.2 Structural helper-data / commitment exposure (measured/structural)

- BCH coset size (2^k): **2** (k=1, n=31, t=15).
- Template min-entropy upper bound before device-secret compromise: **1.0 bit** (structural coset ambiguity).
- Template min-entropy after device-secret compromise (given P,C,s and binding commitment): **0.0 bits** (structural).
- Same-user `P1 XOR P2` is codeword rate: **1.0**.
- Different-user `P1 XOR P2` is codeword rate: **1.0**.
- Same-user codeword collision rate (k=1, independent draws): **0.43137**.
- Helper XOR is codeword rate (all pairs): **1.0**.

**Interpretation:** For code-offset `P=w XOR c`, same-user `P1 XOR P2 = c1 XOR c2` is always a BCH codeword (linear code). Different-user `P1 XOR P2 = (w1 XOR w2) XOR (c1 XOR c2)` is a codeword when `w1 XOR w2` is a codeword; here all templates are identical, so it is always a codeword. This yields no linkability signal in this dataset/quantizer.

### 6.3 One vs two helper records (measured)

| Condition | Users | Candidate count mean | Intersection count mean | Rank-1 rate | Posterior entropy mean (bits) | Codeword recovered rate | Template Hamming mean |
|---|---:|---:|---:|---:|---:|---:|---:|
| one_record | 51 | 2.0 | 2.0 | 1.0 | 1.186e-09 | 1.0 | 0.0 |
| two_records | 51 | 2.0 | 2.0 | 1.0 | 1.186e-09 | 1.0 | 0.0 |

**Reading:** A second independent helper record does not reduce the coset intersection (both 2.0) because same-user `P1 XOR P2` is a codeword; the candidate set remains the same coset. With identical templates and k=1, rank-1/Hamming recovery is at ceiling in both cases.

### 6.4 Linkability (E, independent enrolments)

| Condition/population | AUC | Balanced acc. | TPR | FPR | n_pairs | TP/FP/TN/FN |
|---|---:|---:|---:|---:|---:|---:|
| independent_balanced | 0.5 [0.5,0.5] | 0.5 | 1.0 [1.0,1.0] | 1.0 [1.0,1.0] | 102 | 51/51/0/0 |
| independent_full | 0.5 [0.5,0.5] | 0.5 | 1.0 [1.0,1.0] | 1.0 [1.0,1.0] | 5151 | 51/5100/0/0 |
| distinct_balanced | 0.5 [0.5,0.5] | 0.5 | 1.0 [1.0,1.0] | 1.0 [1.0,1.0] | 102 | 51/51/0/0 |
| distinct_full | 0.5 [0.5,0.5] | 0.5 | 1.0 [1.0,1.0] | 1.0 [1.0,1.0] | 5151 | 51/5100/0/0 |

**Reading:** XOR-syndrome/codeword linkability is uninformative (AUC 0.5) because both same-user and different-user pairs produce codeword XORs under identical templates. This is **not** evidence of general unlinkability.

### 6.5 Entropy comparison with E3 (measured)

| E4 metric | E4 value (CI) | E3 reference | Diff | Note |
|---|---:|---:|---:|---|
| marginal_min_entropy_mean_bits | n/a | 0.467526 | n/a | Directly comparable metric not recomputed by E4 aggregate. |
| marginal_min_entropy_descriptive_sum_bits | n/a | 14.493309 | n/a | Directly comparable metric not recomputed by E4 aggregate. |
| joint_plugin_shannon_bits | n/a | 7.609107 | n/a | Directly comparable metric not recomputed by E4 aggregate. |
| helper_exposed_cross_entropy_bits | 31.00404 [30.992213, 31.016435] | 31.004040 (E3 S3 reference) | 0.0 | Reference-only comparison: both are attacker cross-entropy upper bounds, not entropies. |
| commitment_compromised_cross_entropy_bits | 31.00404 [30.992606, 31.015857] | 31.004040 (E3 S3 reference) | 0.0 | Reference-only; device-secret compromise gives same exposed-template view as E3 S3. |

**Interpretation:** E4's helper-exposed and compromised cross-entropy estimates match the E3 exposed-template reference (31.00404 bits). E4 did not recompute the three direct E3 marginal/joint baseline metrics (reported as n/a) — a reporting limitation; the E3 values remain the baseline reference.

## 7. Artifacts generated

**Raw CSVs (`results/raw/`):** `E4_attacker_views.csv` (6 rows), `E4_guessing_scores.csv` (51000), `E4_linkability_scores.csv` (5151), `E4_helper_record_comparison.csv` (102).  
**Processed CSVs (`results/processed/`):** `E4_scenario_comparison.csv` (182), `E4_user_leakage_metrics.csv` (51), `E4_linkability_metrics.csv` (55), `E4_entropy_comparison.csv` (5).  
**Figures (`figures/`):** `E4_attacker_view_comparison.png`, `E4_guessing_success_comparison.png`, `E4_linkability_roc.png`, `E4_linkability_confusion_matrix.png`, `E4_entropy_comparison.png`, `E4_multiple_record_leakage.png`.  
**Summary/report/logs:** `results/E4_summary.json`, `results/E4_report.md`, `logs/E4_execution.log`, `logs/E4_tests.log`.

## 8. Limitations / failures

- `13ExperimentsGuide.md` absent from repository; E4 followed the supplied task spec.
- No Poseidon/final QPriv-ZTA commitment implementation in repository; SHA-256 reference commitment used for verification-structure measurement only.
- Frozen quantizer degeneracy (all 51 enrolled templates identical) dominates template-recovery and linkability outcomes; this is a property of the current pipeline, not an E4 tuning choice.
- E4 entropy comparison did not recompute all direct E3 marginal/joint metrics (n/a rows); E3 reference values retained.
- `BCH_31_1_t15` is reused as frozen by E2 but was not defensible in E2; E4 preserves this negative result.
- E4 does not claim cryptographic security of the 31-bit representation.
- The first full E4 run failed late due to plotting/forbidden-column-guard bugs; bugs were fixed and E4 was rerun to completion. Final reported artifacts are from the completed rerun.

## 9. Go/No-Go assessment (evidence-based)

- **Is helper-data exposure acceptable under the tested attacker model?** **No-Go (not acceptable as a defended claim).** Structurally, code-offset helper data constrains the template to a 2^k coset (size 2 for k=1 = 1-bit ambiguity before secret compromise). Empirical attempt-guessing did not improve under exposure, but template recovery is already at ceiling because of quantizer degeneracy; E4 cannot support a claim that helper data is safe.
- **Does commitment exposure change the result?** **No in DB-only model (D, no s); Yes under device-secret compromise (D_compromised).** Without `s`, commitment is not a verification oracle (no candidate verification possible). With `s` (explicit compromise scenario), coset candidate can be exactly verified (structural collapse to 0-bit ambiguity).
- **Are multiple enrolments linkable?** **Not demonstrably by the tested XOR-syndrome/codeword method in this dataset** (AUC 0.5, TPR=FPR=1.0 due to identical templates / all-codeword XORs). This is not a general unlinkability proof.
- **Does the current construction need modification?** **Yes.** Required before security claims: non-degenerate quantizer/representation, defensible BCH regime (E2 already not defensible), explicit/final commitment and secret-handling design, and re-evaluation under the corrected pipeline.
