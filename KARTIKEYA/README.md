# QPriv-ZTA — Experiment E1: Behavioral Accuracy

This repository implements and executes **Experiment E1** from the QPriv-ZTA
experimental guide: a classifier/matcher-only baseline for keystroke-dynamics
authentication. It deliberately stops before fuzzy reconstruction, ZKP,
ML-KEM or ML-DSA. E2 is **not** implemented here.

> **Scope guardrail.** The results are a behavioral-matcher baseline, not the
> accuracy of the complete QPriv-ZTA framework. The CMU benchmark is a
> fixed-password typing dataset, not continuous free-text typing; no
> false-accepts-per-hour or real-time detection claim follows from it.

**Final measured report:** [`results/E1_report.md`](results/E1_report.md).

---

## 1. Dataset

**CMU Keystroke Dynamics Benchmark Dataset** (Killourhy & Maxion, DSN 2009).

- Official page: <https://www.cs.cmu.edu/~keystroke/>
- File: `DSL-StrongPasswordData.csv`
- Download: <https://www.cs.cmu.edu/~keystroke/DSL-StrongPasswordData.csv>
- 51 typists, 8 sessions, 50 correct repetitions per session, 31 timing
  features, 20,400 rows.
- Official MD5: `470235f96568f28f9ea0da62234ec857`
- SHA-256 of the file used here:
  `b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33`
- Downloaded on 2026-12-02 from the official CMU URL.

### Setup

```bash
mkdir -p data/raw
# Download the CSV from the official URL above and place it at:
#   data/raw/DSL-StrongPasswordData.csv
```

The loader verifies both hashes before running. Missing values, duplicate
attempt keys and malformed rows raise an error; no trial is silently dropped.

---

## 2. Frozen split

| Sessions | Purpose | Attempts per subject |
|---|---|---:|
| 1–3 | Enrolment / model fitting and quantizer thresholds | 150 |
| 4 | Validation / threshold selection only | 50 |
| 5–8 | Final test, scored once after threshold freeze | 200 |

The split manifest is written to `configs/split_manifest.csv`. It uses
pseudonymous `U001`-style subject labels, and no attempt key appears in more
than one split.

**Leakage controls**

- Standardisation, covariance, quantizer thresholds and templates are fitted on
  enrolment attempts only.
- Acceptance thresholds are selected on session 4 only and then frozen.
- Sessions 5–8 are not used for any fitting or threshold selection.
- EER and AUC are reported from the test scores as descriptive ranking
  summaries; the deployed threshold itself never comes from test data.

---

## 3. Models

### Primary: regularised one-class Mahalanobis detector

For each user:

1. Estimate the mean and covariance from the 150 enrolment attempts.
2. Regularise the covariance:
   `Sigma_reg = Sigma + lambda * (trace(Sigma) / 31) * I`, with
   `lambda = 1e-3`.
3. Score an attempt by its Mahalanobis distance from the enrolment mean.

The 31 CMU features contain 10 exact linear dependencies
(`DD = H + UD`), so the unregularised covariance has rank 21 and is singular.
The fixed relative ridge is a numerical-stability choice, not a test-tuned
hyperparameter.

**Score direction:** distance is non-negative and larger = more dissimilar;
similarity is `-distance`; accept when `distance <= threshold`.

### Secondary baselines

- Euclidean distance from the standardised enrolment centroid.
- Manhattan distance from the standardised enrolment centroid.

Standardisation uses enrolment-only means and standard deviations.

### Threshold selection

The validation ROC is scanned with the rule `accept if distance <= t`. The
threshold is the linearly interpolated point where FAR = FRR (documented in
`src/metrics.py`). Validation uses the user's 50 genuine session-4 attempts and
the other 50 subjects' session-4 attempts (2,500 impostor attempts). The
threshold is frozen before test scoring.

---

## 4. 31-bit quantization baseline

For each user and each of the 31 timing features:

1. Threshold = median of the 150 enrolment attempts.
2. Bit = 1 if the value is `>=` the threshold, otherwise 0.
3. Template = bitwise majority across enrolment attempts.
4. Exact majority ties are broken to 1.
5. Validation/test attempts use the **unchanged** enrolment thresholds.
6. Hamming distance to the template is the anomaly distance; its threshold is
   chosen on validation and frozen before test.

**Measured consequence (important).** A median threshold with a `>=` rule
guarantees that at least half of the enrolment bits are 1 for every feature.
With exact ties broken to 1, the majority template is therefore **all ones for
every user**. This is a genuine negative finding about the first-pass 31-bit
representation, not a hidden implementation error. It is recorded in
`results/E1_summary.json` (`quantization_summary`) and discussed in the E1
report. E2 must revise the quantizer (for example, use a threshold that does
not force 50 % ones, an odd reference subset, or a different encoding) before
fuzzy reconstruction.

No BCH/fuzzy reconstruction, helper data, ZKP, or post-quantum cryptography is
implemented in E1.

---

## 5. Project structure

```text
qpriv-zta-experiments/
├── data/raw/                  # original dataset (not committed)
├── configs/
│   ├── config.yaml            # frozen configuration
│   ├── split_manifest.csv     # generated
│   └── subject_pseudonym_map.csv   # local only; not committed
├── src/
│   ├── data_loader.py
│   ├── preprocessing.py
│   ├── split_dataset.py
│   ├── behavioral_model.py
│   ├── quantization.py
│   ├── metrics.py
│   ├── visualization.py
│   └── run_e1.py
├── results/
│   ├── raw/E1_scores.csv
│   ├── processed/E1_user_metrics.csv
│   ├── processed/E1_aggregate_metrics.csv
│   ├── E1_summary.json
│   └── E1_report.md          # final measured report
├── figures/                   # six PNG figures
├── tests/                     # pytest suite
├── logs/                      # run log, environment, timings
├── requirements.txt
└── README.md
```

---

## 6. Installation and execution

Tested with Python 3.13.14 on Windows 11 (AMD Ryzen 7 7730U, 16 GiB RAM).

```bash
cd qpriv-zta-experiments
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/WSL: source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt

python -m pytest -q
python -m src.run_e1
```

The run:

1. loads and validates the dataset and verifies both hashes;
2. writes the split manifest;
3. fits per-user Mahalanobis, Euclidean and Manhattan models;
4. selects and freezes validation thresholds;
5. evaluates the untouched test split once;
6. runs the 31-bit quantization analysis;
7. computes FAR/FRR/EER/AUC, per-user and aggregate metrics with user-level
   bootstrap confidence intervals;
8. writes six figures, three CSVs, a JSON summary, a run log, environment
   report and timing table.

All paths are resolved relative to the project root, so the command works from
the project directory.

---

## 7. Outputs

| File | Contents |
|---|---|
| `configs/split_manifest.csv` | one row per attempt: pseudonym, session, rep, split |
| `results/raw/E1_scores.csv` | one row per test attempt with four model distances, thresholds and accept decisions (no raw timing traces) |
| `results/processed/E1_user_metrics.csv` | per-user FAR, FRR, EER, AUC, TP/FP/TN/FN, counts, timings |
| `results/processed/E1_aggregate_metrics.csv` | mean/median/SD/min/max and user-bootstrap CI per model and metric |
| `results/E1_summary.json` | run metadata, dataset/split details, configuration, environment, aggregate results, quantization finding, timings |
| `results/E1_report.md` | final E1 research report with measured results, figures, discussion and limitations |
| `logs/E1_environment.json` | OS, CPU, RAM, Python and package versions |
| `logs/E1_timings.csv` | stage-level wall-clock timings |
| `figures/E1_roc_curve.png` | macro-average ROC curves |
| `figures/E1_det_curve.png` | DET curves on probit axes |
| `figures/E1_score_distribution.png` | genuine vs impostor Mahalanobis distances normalised by each user's threshold |
| `figures/E1_far_frr_comparison.png` | FAR/FRR at the frozen threshold across detectors |
| `figures/E1_per_user_eer.png` | per-user EER, Mahalanobis vs 31-bit Hamming |
| `figures/E1_hamming_distribution.png` | Hamming-distance distribution for the quantized representation |

`results/raw/E1_scores.csv` is about 132 MB. It is generated locally and is
ignored by git to keep the checkout small; the processed metrics, summary,
figures and report are tracked.

---

## 8. Reproducibility and integrity

- Random seed: `20241202` (used only by the user-level bootstrap).
- Dataset and split are frozen in `configs/config.yaml`.
- Exported result files use pseudonymous `U***` subject labels.
- `configs/subject_pseudonym_map.csv` is a local mapping and is not part of the
  public result tables.
- Raw keystroke traces are never exported; only derived distances/scores are.
- No expected accuracy values are hard-coded, and no trial is removed.
- Actual results are in `results/` and in the final E1 report; they are not
  copied from the original benchmark paper.

---

## 9. Known limitations

- Fixed-text password typing only (`.tie5Roanl`), not free text.
- 51 subjects from one university community; not a deployment population.
- The CMU data are discrete password attempts, so no continuous-authentication
  latency or false-accept-per-hour claim is made.
- The validation split has 50 genuine attempts, so the threshold has coarser
  FRR resolution than FAR resolution.
- Impostor test trials reuse each other subject's attempts across target users
  (the balanced CMU-style design); per-user and macro summaries are reported.
- The first-pass 31-bit quantizer is degenerate under the frozen tie rule; see
  Section 4. This motivates revision before E2.
- This is a matcher baseline, not the complete QPriv-ZTA protocol.
