# E4 — Helper-Data Leakage Report

- Run ID: `E4_20261204T143438Z_d0341a`
- Timestamp (UTC): `2026-12-04T14:34:38.151382+00:00`
- Config hash: `64b197b3322cbf7eec1b134158cdde7cae6cdfcab6a88f0483a44e623f2eb18b`
- Git commit: `30d18f33e3b06e5f0e37b767ef79e19c7b6c89af`

## 1. Scope and integrity

- Frozen E1 dataset/split/quantizer and frozen E2 BCH configuration were reused.
- Attacker models were fitted on auxiliary users' enrolment data only; target test attempts were used for scoring only (`target_test_attempts_used_in_fit=0`).
- No raw traces, bit strings, templates, codewords, device secrets, commitment values, or reconstructed secrets were exported.
- Frozen E1/E2/E3 outputs unchanged: `True`.
- Dataset unchanged: `True`.

## 2. Dependency audit

- `13ExperimentsGuide.md` present: `False`. 13ExperimentsGuide.md was not found anywhere in the repository. E4 follows the written E4 specification supplied with the task.
- Commitment implementation present before E4 reference module: `True`.
- Commitment construction used: `sha256_reference_e4` — REFERENCE construction added for E4 only. The repository did not contain the paper's Poseidon/final commitment; results describe the verification structure of a hiding, binding commitment, not Poseidon itself.
- The commitment results measure verification structure (availability of `s`), not a Poseidon/final QPriv-ZTA commitment.

## 3. Dataset / split / configuration

- Dataset: `data/raw/DSL-StrongPasswordData.csv`
- MD5: `470235f96568f28f9ea0da62234ec857`
- SHA-256: `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33`
- Users: 51, features: 31
- Attempts per split: {'enrolment': 7650, 'validation': 2550, 'test': 10200}
- Quantizer: `median_ge_tie1` (bit_rule=ge, majority_tie=1)
- BCH: `BCH_31_1_t15` (n=31, k=1, d=31, t=15, selected_by=E2, defensible=False)
- BCH note: E2 selected BCH_31_1_t15 but marked it not defensible (genuine 0.2225, impostor 0.3957, Youden J -0.1733). E4 reuses it unchanged; the negative result is preserved.

## 4. Measured template degeneracy (critical)

- Unique enrolled templates: 1 / 51
- All templates all-ones: `True`
- Template ones range: 31..31

Interpretation: under the frozen E1 median_ge_tie1 quantizer, every enrolled template is identical. Therefore template-recovery and linkability metrics hit a ceiling for *every* attacker view; helper data cannot be shown to add template leakage in this pipeline. This is reported as a measured limitation, not hidden.

## 5. Attacker scenarios

| scenario | label | public_or_server_stored | uses_public_quantizer | uses_helper_data | uses_commitment | uses_device_secret | uses_multiple_records | notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | Auxiliary behavioural data only | Auxiliary data is assumed obtainable; no target field is exposed. | False | False | False | False | False | E3 S0 baseline reused without modification. |
| B | Auxiliary data + public quantizer Q | Sensitivity: Q is local in the current design. | True | False | False | False | False | E3 S1 sensitivity reused; must not be described as normally exposed. |
| C | Auxiliary data + helper data P | P is public helper data by construction. | False | True | False | False | False | The attacker does not receive c or s; c is only inferred if the template is known. |
| D | Auxiliary data + P + commitment C + server metadata | C and metadata are server-stored; s is device-held. | False | True | True | False | False | Normal database-compromise view. Commitment exposure does not imply s exposure. |
| D_compromised | D + device secret s (separate compromise) | C and metadata are server-stored; s is compromised from the device. | False | True | True | True | False | Synthetic/test-account compromise scenario; s is never exported. |
| E | Multiple independent helper records + public metadata | Helper records and public metadata are server-stored. | False | True | False | False | True | The XOR relationship is tested empirically; it is not assumed to prove identity. |

## 6. Scenario headline comparison

| scenario | target_kind | success_at_10 | success_at_100 | success_at_1000 | success_at_10000 | template_hamming | posterior_entropy_bits | bch_word_recovered | commitment_verified_count | commitment_recovery_correct |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | template | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 4.0684 | n/a | 0.0000 | n/a |
| A | attempt | 0.0003 | 0.0026 | 0.0114 | 0.0428 | n/a | n/a | n/a | 0.0000 | n/a |
| B | template | 0.0000 | 0.0392 | 0.0588 | 0.0588 | 14.6078 | 12.9788 | n/a | 0.0000 | n/a |
| B | attempt | 0.0005 | 0.0021 | 0.0068 | 0.0166 | n/a | n/a | n/a | 0.0000 | n/a |
| C | template | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 1.0000 | 0.0000 | n/a |
| C | attempt | 0.0002 | 0.0004 | 0.0008 | 0.0010 | 0.0000 | 0.0000 | 1.0000 | 0.0000 | n/a |
| D | template | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 1.0000 | 0.0000 | n/a |
| D | attempt | 0.0002 | 0.0004 | 0.0008 | 0.0010 | 0.0000 | 0.0000 | 1.0000 | 0.0000 | n/a |
| D_compromised | template | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 |
| D_compromised | attempt | 0.0002 | 0.0004 | 0.0008 | 0.0010 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 |

## 7. Structural helper-data analysis

- BCH coset size (2^k): 2 (k=1)
- Template min-entropy upper bound before device-secret compromise: 1.0 bits (structural, k-bit coset ambiguity).
- Template min-entropy after device-secret compromise (given P,C,s and binding commitment): 0.0 bits (structural).
- Same-user P1 XOR P2 is codeword rate: 1.0000
- Different-user P1 XOR P2 is codeword rate: 1.0000
- Same-user codeword collision rate (k=1, independent draws): 0.4314

Interpretation: for the code-offset construction, `P1 XOR P2 = (w XOR c1) XOR (w XOR c2) = c1 XOR c2`. Since BCH codes are linear, this XOR is always a codeword for same-user records. For different users, `P1 XOR P2 = (w1 XOR w2) XOR (c1 XOR c2)` is a codeword only when `w1 XOR w2` is a codeword. In this dataset all templates are identical, so the XOR is a codeword for both same-user and different-user pairs — making XOR-syndrome linkability uninformative. This is a measured consequence of template degeneracy plus the linear code-offset construction, not a general proof of unlinkability.

## 8. Linkability (E: multiple independent helper records)

- **independent_full**: AUC=0.5000 (CI 0.5000-0.5000), balanced_acc=0.5000, TPR=1.0000 (CI 1.0000-1.0000), FPR=1.0000 (CI 1.0000-1.0000), n=5151.0
- **independent_balanced**: AUC=0.5000 (CI 0.5000-0.5000), balanced_acc=0.5000, TPR=1.0000 (CI 1.0000-1.0000), FPR=1.0000 (CI 1.0000-1.0000), n=102.0
- **distinct_full**: AUC=0.5000 (CI 0.5000-0.5000), balanced_acc=0.5000, TPR=1.0000 (CI 1.0000-1.0000), FPR=1.0000 (CI 1.0000-1.0000), n=5151.0
- **distinct_balanced**: AUC=0.5000 (CI 0.5000-0.5000), balanced_acc=0.5000, TPR=1.0000 (CI 1.0000-1.0000), FPR=1.0000 (CI 1.0000-1.0000), n=102.0

Note: a linkability AUC near 0.5 here reflects identical enrolled templates under the frozen quantizer and the resulting codeword-level structure; it must NOT be interpreted as a general proof that independent enrolments are unlinkable in other quantizer/code settings.

## 9. One vs two helper records

- **one_record**: users=51, candidate_count_mean=2.0000, intersection_count_mean=2.0000, rank1_rate=1.0000, posterior_entropy_bits_mean=0.0000, codeword_recovered_rate=1.0000
- **two_records**: users=51, candidate_count_mean=2.0000, intersection_count_mean=2.0000, rank1_rate=1.0000, posterior_entropy_bits_mean=0.0000, codeword_recovered_rate=1.0000

## 10. Entropy comparison with E3

| e4_metric | e4_value | e4_ci_low | e4_ci_high | e3_metric | e3_value | difference_e4_minus_e3 | note |
| --- | --- | --- | --- | --- | --- | --- | --- |
| marginal_min_entropy_mean_bits | n/a | n/a | n/a | mean_marginal_min_entropy_bits_test | 0.4675 | n/a | Directly comparable: mean per-bit marginal min-entropy on test. |
| marginal_min_entropy_descriptive_sum_bits | n/a | n/a | n/a | sum_marginal_min_entropy_bits_test_descriptive | 14.4933 | n/a | Directly comparable: descriptive sum, NOT a joint min-entropy. |
| joint_plugin_shannon_bits | n/a | n/a | n/a | joint_plugin_shannon_bits_test_user_mean | 7.6091 | n/a | Directly comparable: per-user plug-in joint Shannon on test. |
| helper_exposed_cross_entropy_bits | 31.0040 | 30.9922 | 31.0164 | conditional_exposed_template_marginal_joint_word_cross_entropy_bits | 31.0040 | 0.0000 | Reference only: E3 exposed-template marginal vs E4 helper-conditional model; both are attacker cross-entropy upper bounds, not entropies. |
| commitment_compromised_cross_entropy_bits | 31.0040 | 30.9926 | 31.0159 | conditional_exposed_template_marginal_joint_word_cross_entropy_bits | 31.0040 | 0.0000 | Reference only: device-secret compromise gives the same exposed-template attacker view as E3 S3. |

All entropy values are empirical/structural estimates, not formal security proofs or guaranteed lower bounds.

## 11. Tests

- Command: `C:\Users\KARTIK\AppData\Local\Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0\python.exe -m pytest tests -q`
- Passed: 177, failed: 0, errors: 0, skipped: 0
- Summary: `177 passed in 33.47s`
- Log: `logs/E4_tests.log`

## 12. Limitations

- All 51 enrolled templates are identical under the frozen E1 quantizer.
- Template recovery is therefore at a ceiling for every attacker view; helper data cannot be shown to add template leakage in this pipeline.
- BCH_31_1_t15 was selected by E2 but marked not defensible; E4 preserves that negative result.
- The repository had no commitment implementation and no 13ExperimentsGuide.md; both gaps are reported.
- Attacker models use auxiliary users' enrolment data only; target test attempts are used for scoring, never fitting.
- Structural bounds (k bits before device-secret compromise, 0 bits after) are labelled separately from empirical estimates.
- `13ExperimentsGuide.md` was absent; E4 followed the task specification and existing E1-E3 conventions.
- No Poseidon/final QPriv-ZTA commitment implementation exists in the repository; E4 used a labelled SHA-256 reference commitment to measure verification structure.
- The frozen quantizer degeneracy (all identical templates) dominates template-recovery and linkability outcomes; this is a property of the current pipeline, not an E4 tuning choice.
- E4 does not claim cryptographic security of the 31-bit representation.

## 13. Conclusion / go-no-go

- **Helper-data exposure (normal C/D, s unavailable):** The helper record exposes a coset of size 2^k (here 2). For this frozen BCH (k=1) that is a 1-bit structural ambiguity before device-secret compromise. Under the current degenerate quantizer, empirical template recovery is already at ceiling without helper data, so E4 cannot show *additional* empirical template leakage; the structural coset constraint is the measurable exposure.
- **Commitment exposure (D, no s):** Without `s`, the commitment is not a verification oracle for codeword candidates (measured by commitment_verified_count=0 in the normal scenario). It does not improve recovery over C in the tested model.
- **Device-secret compromise (D_compromised):** With `s`, the commitment+helper allows exact verification of the coset candidate (structural/empirical recovery as measured). This is a stronger compromise scenario and must be treated separately.
- **Multiple enrolments linkable?** Not demonstrably by the XOR-syndrome/codeword test in this dataset because all templates are identical; both same-user and different-user XORs are codewords. This is NOT evidence of general unlinkability.
- **Go/No-Go:** NO-GO for claiming helper-data safety from this evidence. The frozen quantizer degeneracy and BCH_31_1_t15 (E2 not defensible) mean the current construction is not defensible as evaluated. The code-offset helper data structurally constrains the template to a 2-candidate coset (k=1), and device-secret compromise collapses that ambiguity. The construction needs redesign (non-degenerate quantizer, defensible BCH regime, and a specified commitment/secret-handling design) before security claims.
