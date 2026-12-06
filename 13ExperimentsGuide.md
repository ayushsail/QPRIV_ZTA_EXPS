# QPriv-ZTA — Experimental Execution Guide (E1–E13)

**Research paper:** *QPriv-ZTA: A Privacy-Preserving Behavioral Biometric Continuous Authentication Framework for Zero Trust Architectures Using Post-Quantum Key Establishment*  
**Document purpose:** Practical laboratory instructions for a three-member research team.  
**Status:** Pre-experimental plan. No measurements or experimental results are included in this guide.

---

## 0. Important instructions before beginning

This guide converts the 13 experiments in the QPriv-ZTA manuscript drafts into a reproducible work plan. It is written for a small team using a commodity laptop or desktop and free/open-source research software.

**Do not treat the expected outputs below as achieved results.** They are hypotheses, test outcomes to look for, or files/tables that the experiment should produce. Actual values must come only from the team’s runs.

### 0.1 Design decisions that must be frozen before the experiments

The two manuscript drafts describe the same broad framework but do not fully freeze every implementation choice. The team must resolve and document the following before collecting final readings. Do not mix different choices between experiments.

1. **Behavioral modality:** The recommended first implementation is keystroke dynamics. The CMU benchmark described below contains keystroke timing data; it does not contain mouse or touch data. Do not report mouse/touch experiments if they were not collected.
2. **Dataset and feature encoding:** Freeze the dataset, the features, the quantizer, the bit-string length, and the rule used to form an enrolment template. The example implementation in this guide starts with the 31 timing features in the CMU dataset and a 31-bit quantized representation. This is a research baseline, not a claim that 31 bits contain sufficient cryptographic entropy.
3. **Fuzzy construction:** The Claude draft describes a code-offset/BCH construction: enrolment bit-string `w`, randomly selected BCH codeword `c`, helper data `P = w XOR c`, and reconstruction by decoding `w' XOR P`. The team should implement and report this construction consistently if it is the design selected for the prototype. Record the exact `[n,k,d]` code and correction radius `t`, where `t <= floor((d-1)/2)`.
4. **ZKP relation:** The drafts differ in how they describe proving fuzzy reconstruction. The practical reference design used here is a **verify-not-decode** relation: the client runs the decoder locally, while the circuit checks that the private fresh bit-string is within Hamming distance `t` of the enrolled representation through the code-offset relation, that `c` is a valid codeword, that the commitment is correct, and that the proof is bound to the current challenge/session/resource/transcript. If the team instead implements the entire decoder inside the circuit, record that as a different circuit design and re-run E7 and E13. Never describe an off-circuit decoder as if the ZKP circuit itself executed it.
5. **Device secret:** The Claude draft uses a high-entropy device-held secret `s` in a commitment such as `C = Poseidon(c || s)`. Keep `s` separate from the server database. Record how it is generated and protected. A software file is only a prototype store; it is not equivalent to a non-exportable hardware-backed key.
6. **Proof-system scope:** The prototype drafts mention Groth16. Groth16 uses classical pairing-based assumptions and requires a circuit-specific trusted setup. Therefore, even with ML-KEM and ML-DSA, the prototype must not be described as fully post-quantum end-to-end.

**Freeze sheet (complete before E1):**

| Item | Team decision to record |
|---|---|
| Dataset and version/hash |  |
| Biometric modality |  |
| Feature columns and preprocessing |  |
| Quantizer and thresholds |  |
| Bit-string length `n` |  |
| BCH code parameters `[n,k,d]` and `t` |  |
| Helper-data format and storage location |  |
| Commitment/hash construction |  |
| Device-secret generation and storage |  |
| ZKP backend, circuit version and public inputs |  |
| ML-KEM parameter set(s) |  |
| ML-DSA parameter set(s) |  |
| OS, CPU, RAM and software versions |  |
| Random seeds and Git commit |  |

### 0.2 Recommended dataset for the first implementation

Use the **CMU Keystroke Dynamics Benchmark Dataset (Killourhy and Maxion, DSN 2009)** as the initial public benchmark, unless the supervisor/team has already approved another dataset. The official dataset page states that it contains 51 typists, each typing the same password 400 times over eight sessions, with 50 correct repetitions per session. Each row contains `subject`, `sessionIndex`, `rep`, and 31 timing features. The 31 timing features include key hold times (`H.*`), keydown-to-keydown digraph times (`DD.*`), and keyup-to-keydown digraph times (`UD.*`). Some `UD` values can be negative; do not remove them merely because they are negative.

- Official dataset page: https://www.cs.cmu.edu/~keystroke/
- The data page and its original evaluation methodology should be read before processing. If your experiment uses a different split or classifier, state clearly that your evaluation differs from the original study.
- This is a fixed-text password-typing benchmark, not unrestricted free-text typing. State this limitation in the paper.
- Do not use the 51 people in the team as the entire evaluation population. The team can test the software, but use the benchmark or an appropriately approved larger study for research results.

**Suggested temporal split for this project:**

| Split | CMU sessions | Purpose |
|---|---:|---|
| Enrolment/training | 1–3 | Fit user-specific normalization/quantization and build the enrolled template |
| Validation | 4 | Select thresholds and reconstruction parameters; no final reporting from this split |
| Test | 5–8 | Final genuine and impostor testing; do not tune using this split |

Each CMU session contains 50 repetitions. This suggested split uses the first 150 attempts for enrolment, the next 50 for validation, and the final 200 for testing. It is a project split and is not identical to every split used in the original benchmark paper. Record the split exactly. Do not distribute overlapping windows from the same recording across enrolment, validation and test.

### 0.3 Suggested first-pass feature-to-bit representation

The CMU file has 31 timing features per attempt. For a simple reproducible first prototype:

1. Use only the 31 timing columns as biometric inputs. Keep `subject`, `sessionIndex`, and `rep` only as labels/metadata for splitting and evaluation.
2. For each enrolled user and each feature column, calculate a threshold using enrolment data only (for example, the enrolment median). Save the 31 thresholds as that user's quantizer `Q`.
3. Convert one attempt to a 31-bit word: bit `j = 1` when feature `j` is at or above its enrolment threshold, otherwise bit `j = 0`. Use a documented tie rule for exact equality.
4. Build the user's enrolled bit-string `w` by taking the bitwise majority across the enrolment attempts. If there is a tie, use the same fixed rule for every user.
5. Convert every validation/test attempt with the **unchanged** enrolment quantizer. Do not recompute thresholds on test data.
6. Start with BCH codes whose length is `n = 31`, if the chosen library supports the required primitive BCH code. Otherwise select a supported code length and define a documented encoding that maps the feature representation to exactly that length. Do not silently pad bits or change `n` between runs.
7. Sweep valid BCH configurations and correction radii. A code's `t` must not exceed its guaranteed correction capability. Record the actual `[n,k,d]`, generator polynomial/matrix, parity-check matrix and decoder implementation.

This simple 31-bit quantizer is only a starting experimental representation. It may be too unstable or have too little entropy. E1–E4 are specifically intended to find that out. A 256-bit cryptographic output or a 256-bit hash does **not** mean the behavioral source contains 256 bits of entropy.

### 0.4 Team roles

The three members should share a single repository and a single frozen configuration, but assign ownership to avoid duplicated work.

| Member | Primary ownership | Supporting work |
|---|---|---|
| Member 1 — Behavioural/data | E1 accuracy, dataset parsing, feature extraction, quantization, split control | Assist E2 and E12 |
| Member 2 — Fuzzy/attacks | E2 reconstruction, E3 entropy, E4 leakage, E8 replay, E9 injection, E10 database compromise, E11 key substitution | Assist E12 and security interpretation |
| Member 3 — Cryptography/integration | E5 ML-KEM, E6 ML-DSA, E7 ZKP, E13 end-to-end latency | Integrate protocol and lead E12 |

**All three members should review and sign off on:** the freeze sheet, test-split integrity, attack scripts, raw result CSVs, and final summaries. E12 requires the integrated variants from all owners.

### 0.5 Recommended software stack

Use one consistent Linux environment for all reported benchmark runs. On Windows machines, Ubuntu under WSL2 is a practical option. Record exact versions; do not write “latest” in the paper.

| Purpose | Recommended software | Use |
|---|---|---|
| Main implementation | Python 3.x, `venv`, pip | Feature processing, experiments, orchestration |
| Data analysis | NumPy, pandas, SciPy, scikit-learn | Dataframes, statistics, classification, ROC/DET metrics |
| Plots | Matplotlib | ROC/DET curves, distributions, latency plots |
| Error-correcting code | A BCH-capable library such as `bchlib` or `galois`, or a reviewed in-house implementation | BCH encode/decode and code parameters |
| PQC | Open Quantum Safe `liboqs` and `liboqs-python` | ML-KEM and ML-DSA prototype benchmarks |
| ZKP | Circom 2.x and `snarkjs` | Circuit compilation, Groth16 setup, proof generation and verification |
| Tests | pytest | Unit tests and repeatable test cases |
| Resource measurement | psutil; OS process tools | CPU/RAM sampling |
| Version control | Git | Commit hash and reproducibility |
| Optional isolation | Docker | Same environment across team machines |
| Optional network emulation | Linux `tc netem` | Controlled delay/loss tests for E13 |

**Python environment example (Ubuntu/WSL2):**

```bash
mkdir qpriv-zta-experiments
cd qpriv-zta-experiments
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install numpy pandas scipy scikit-learn matplotlib psutil pytest
```

Add the selected BCH package after checking compatibility and documenting its version, for example:

```bash
pip install bchlib
# OR, if the selected code implementation uses it:
pip install galois
```

Do not install both and switch implementations mid-experiment without recording a new configuration. For `liboqs`, use the official Open Quantum Safe installation instructions and the matching `liboqs-python` binding. For Circom and `snarkjs`, use the official project installation instructions. Pin the versions/commit hashes after a successful known-answer test.

Useful official documentation:

- Open Quantum Safe `liboqs`: https://github.com/open-quantum-safe/liboqs
- Open Quantum Safe Python bindings: https://github.com/open-quantum-safe/liboqs-python
- Circom documentation: https://docs.circom.io/
- `snarkjs` project: https://github.com/iden3/snarkjs
- NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204 (ML-DSA): https://csrc.nist.gov/pubs/fips/204/final

The NIST FIPS pages include errata/update notices. Before freezing your library build, check the current NIST errata and ensure your implementation uses the standardized ML-KEM/ML-DSA algorithms and correct parameter sets. `liboqs` is a research/prototyping library; do not imply that using it makes the application a certified or production-validated cryptographic module.

### 0.6 Repository and reading templates

Use this structure so another researcher can reproduce the runs:

```text
qpriv-zta-experiments/
  data/                 # Original dataset kept read-only; do not commit private raw traces
  configs/              # frozen_config.yaml, split_manifest.csv
  src/                  # feature, fuzzy, proof, PQC, protocol code
  circuits/             # Circom source and circuit build metadata
  tests/                # unit tests, protocol tests, attack tests
  results/raw/          # append-only CSV/JSON output from each run
  results/processed/    # aggregated metrics and confidence intervals
  figures/              # exported charts
  logs/                 # run logs, errors and environment report
  README.md
```

At the beginning of each run, save: run ID, date/time, operator, Git commit, dataset hash/version, configuration hash, random seed, OS, CPU model, physical/logical cores, RAM, Python/Node/Circom/snarkjs/liboqs/BCH library versions, and parameter sets. Save raw results before calculating averages.

**Minimum CSV columns for most experiments:**

`run_id, timestamp, experiment_id, user_id_pseudonym, session_id, trial_id, split, parameter_set, seed, repetition, outcome, duration_ms, notes`

Add experiment-specific columns rather than overloading `notes`. Use pseudonymous subject labels in exported results. Never put raw keystroke traces, reconstructed secrets, device secrets, secret keys or private witnesses in logs or screenshots.

### 0.7 Common metric definitions and reporting rules

- **FAR (False Acceptance Rate):** impostor attempts accepted / total impostor attempts.
- **FRR (False Rejection Rate):** genuine attempts rejected / total genuine attempts.
- **EER (Equal Error Rate):** error rate at the threshold where FAR and FRR are equal or interpolated to equality.
- **ROC-AUC:** area under the receiver operating characteristic curve; state which class is treated as positive and how score direction is defined.
- **Reconstruction success:** samples for which the fuzzy reconstruction outputs the enrolled secret/codeword correctly / samples attempted.
- **Impostor reconstruction rate:** impostor samples that reconstruct the enrolled value / impostor samples attempted.
- **Latency:** record per-operation timings in milliseconds; report median and P95 at minimum, and P50/P95/P99 for E13. Also report sample count and warm-up procedure.
- **Confidence intervals:** where user-level variability matters, bootstrap by user/subject, not by treating every typing attempt as independent. State bootstrap method, number of resamples and confidence level.
- **Pre-register thresholds:** choose thresholds on validation data, freeze them, and evaluate the test split once. Do not tune test thresholds and then report the same test performance as unbiased.
- **Negative results matter:** high FRR, low entropy, helper-data leakage, large proofs, successful injection, or high latency must be retained and discussed.

---

# E1 — Behavioral Accuracy

## 1. Experiment Aim & Objective

**Aim:** Evaluate how reliably the selected behavioral representation distinguishes a genuine enrolled user from impostors during repeated authentication.

**Objectives:**
- Establish a classifier/matcher-only baseline before adding fuzzy reconstruction or cryptographic components.
- Measure FAR, FRR, EER and ROC-AUC using genuine and impostor attempts that are separated from enrolment in time.
- Determine whether the chosen features and quantizer are sufficiently stable to justify E2.
- Quantify variation between users rather than reporting only one overall average.

## 2. How to Perform — Step-by-Step Guide

**Software:** Python, pandas, NumPy, scikit-learn, SciPy and Matplotlib. Use the common environment in Section 0.5.

1. Download the CMU CSV dataset from the official page. Preserve the original file unchanged. Record its URL, download date, filename and SHA-256 hash.
2. Load the CSV with pandas. Confirm the columns `subject`, `sessionIndex`, `rep`, and the 31 timing-feature columns. Check row count, missing values, duplicate rows and invalid values. Do not use subject/session/repetition identifiers as biometric features.
3. Create the split manifest using the pre-agreed sessions: sessions 1–3 enrolment, session 4 validation, sessions 5–8 test. Store the subject/session/repetition assignment in `configs/split_manifest.csv`.
4. For each target user, train a one-class user model using only that user's enrolment attempts. Select one simple baseline first (for example, a Mahalanobis-distance detector or One-Class SVM). If resources permit, include a second baseline such as Euclidean/Manhattan distance. Document feature scaling and model parameters.
5. For each target user, prepare genuine validation attempts from that user's session 4 and impostor validation attempts from other users. Use validation scores to choose the acceptance threshold. Freeze the threshold before the test run.
6. Run the frozen detector on genuine test attempts from the target user's sessions 5–8 and impostor test attempts from the other subjects' held-out sessions. Ensure that no target test attempt was used for fitting or threshold tuning.
7. Calculate FAR, FRR, EER and ROC-AUC per user. Plot ROC and DET curves. Aggregate across users with mean, median, standard deviation and user-bootstrap confidence intervals.
8. Save one row per scored attempt in `results/raw/E1_scores.csv`, the per-user summary in `results/processed/E1_user_metrics.csv`, and plots in `figures/`.
9. Run a second analysis using the exact quantization intended for E2. Do not report classifier-only accuracy as the final QPriv-ZTA authentication accuracy; it is a baseline. The post-quantization/fuzzy system performance belongs in E2 and the integrated results.

**Readings to record:** dataset/split IDs; target user; classifier name and parameters; feature scaling; threshold; genuine/impostor trial counts; genuine/impostor scores; TP/FP/TN/FN; FAR; FRR; EER; AUC; run time; per-user dispersion.

**Important:** The CMU benchmark records discrete password attempts, not continuous wall-clock sessions. Do not report “false accepts per hour” or real-time detection delay from this dataset unless you have a separately justified time-duration model or collected continuous-session data.

## 3. Expected Output and Result

- A reproducible baseline script and frozen split manifest.
- Per-user and aggregate FAR, FRR, EER and ROC-AUC tables.
- ROC/DET curves and genuine/impostor score distributions.
- A clear indication of which features/users are difficult to authenticate.

**Expected qualitative observation:** genuine attempts should generally score as more similar to the enrolled user than impostor attempts. No target accuracy is guaranteed. If performance is weak or highly variable, revise the representation before proceeding; do not hide the result.

---

# E2 — Fuzzy Reconstruction

## 1. Experiment Aim & Objective

**Aim:** Test whether a fresh, noisy behavioral bit-string can reconstruct the same enrolled codeword/secret using the selected fuzzy construction.

**Objectives:**
- Measure genuine-user reconstruction success and impostor reconstruction rate.
- Determine how the BCH code parameters, correction radius `t` and quantizer affect reconstruction.
- Measure the error distance between fresh and enrolled bit-strings.
- Select a defensible parameter set for E7, or determine that the current feature representation is unsuitable.

## 2. How to Perform — Step-by-Step Guide

**Software:** Python, NumPy, pandas, the chosen BCH library, pytest and Matplotlib.

1. Use the same dataset split and 31-feature quantizer frozen for E1. Fit per-feature quantization thresholds on enrolment only.
2. Generate the enrolled template `w` for each user using the fixed rule documented in Section 0.3. Keep `w` and any derived codeword private; do not write secrets into the result CSV.
3. Select the BCH code family and record `[n,k,d]`, generator polynomial/matrix, parity-check matrix `H`, and correction radius `t`. Begin with a small parameter sweep over supported code configurations. The BCH decoder's guaranteed correction capability must be respected.
4. For each user, generate a random valid codeword `c` by encoding a random message using the selected BCH encoder. Verify locally that `H · c = 0` over GF(2).
5. Generate helper data using the selected code-offset construction: `P = w XOR c`. Store `P` in the location assumed by the design. Do not store `c` after enrolment in the simulated client state; the client should recover it from a fresh sample during authentication.
6. For every genuine validation/test attempt, compute a fresh bit-string `w'` using the unchanged quantizer. Compute `z = w' XOR P` and run the BCH decoder. Count a success only if the decoder returns the exact enrolled codeword `c` (not merely a non-error status).
7. Repeat the same reconstruction test for impostor attempts using the target user's helper data `P`. Record the number of successful impostor reconstructions.
8. Repeat across each supported `t`/BCH configuration and quantizer setting. Use the validation set to choose a configuration. Freeze it before final test evaluation.
9. Run unit tests: exact enrolment sample must reconstruct; a known error pattern of weight at most `t` should be corrected; test patterns beyond the guaranteed radius should be recorded as failures or decoder-specific outcomes; corrupted helper data should not silently return a valid result.
10. Save per-attempt reconstruction outcomes, Hamming distances, BCH parameters and error messages. Store the recovered `c` only in volatile test memory and erase it after the run.

**Readings to record:** `[n,k,d]`, `t`, quantizer, number of enrolled attempts, number of genuine and impostor attempts, Hamming-distance distribution, genuine reconstruction rate, impostor reconstruction rate, decoder failure count, runtime, and threshold sensitivity.

## 3. Expected Output and Result

- A table of genuine reconstruction success versus impostor reconstruction rate for each code/quantizer configuration.
- Hamming-distance histograms and reconstruction-success-versus-`t` plots.
- A selected parameter set and an explanation of the trade-off between genuine recovery and impostor recovery.

**Expected qualitative observation:** genuine samples should reconstruct more often than impostor samples. Increasing `t` may improve genuine recovery but can also increase impostor reconstruction. If no configuration offers a defensible trade-off, the feature representation or fuzzy construction must be revised before building the ZKP circuit.

---

# E3 — Entropy Estimation

## 1. Experiment Aim & Objective

**Aim:** Determine how much unpredictability exists in the quantized behavioral representation and whether that source is suitable for the proposed cryptographic role.

**Objectives:**
- Estimate the min-entropy or other clearly identified entropy measures of the behavioral representation.
- Examine the impact of feature correlation, repeated observations and public/contextual side information.
- Compare statistical estimates with a practical guessing attack trained on auxiliary users.
- Determine whether the behavioral source can support a secret by itself or must be treated only as a behavioral factor combined with the device-held secret.

## 2. How to Perform — Step-by-Step Guide

**Software:** Python, NumPy, pandas, SciPy, scikit-learn and Matplotlib. Keep the entropy estimator implementation and assumptions in the repository.

1. Use the frozen enrolment/test split and quantizer. Extract the 31-bit words for the target-user samples without exposing raw samples in the results directory.
2. Calculate per-bit and per-feature distributions on enrolment data. For each bit, record the empirical probability of 0 and 1 and the corresponding marginal min-entropy estimate `H_inf(X_j) = -log2(max_x Pr[X_j=x])`.
3. Estimate entropy for the full bit-string using a documented estimator/model. Record sample-size limits and confidence intervals. Do not sum the individual bit entropies and call the sum joint min-entropy unless the required independence assumptions are justified; behavioral bits are likely correlated.
4. Repeat the analysis by user and by session. Examine repeated-session stability, bit-to-bit correlation, and whether the same bits are predictable from neighboring features or the user's previous attempts.
5. Build a practical attacker model: train a predictive/guessing model using auxiliary users' data, then attempt to rank or guess the target user's bit-string from the attacker's permitted side information. Keep target test samples isolated from attacker training.
6. Run guessing attempts under explicit budgets (for example, 10, 100, 1,000 and 10,000 candidate guesses, subject to the size of the dataset/model). Record whether the exact target word is guessed, rank of the true word, and success rate. These budgets are experimental settings, not security levels.
7. Repeat the estimates after conditioning on information the attacker may know, such as the public quantizer parameters, task/password format, feature schema or other metadata that the system actually discloses.
8. Bootstrap by user to show uncertainty. Report results per user and across users; a population average can conceal users with extremely low entropy.
9. Write a conclusion that distinguishes (a) a formal/theoretical entropy bound, (b) an estimator-based value, and (c) observed attacker guessing performance. If only an empirical estimate is available, do not call it a proven lower bound.

**Readings to record:** estimator name and settings; sample count; number of users; per-bit distributions; dependence/correlation diagnostics; estimated entropy and confidence interval; side information; attacker model; guess budget; hit rate; true-word rank; per-user minimum/median/maximum.

## 3. Expected Output and Result

- Entropy estimate table before and after conditioning on declared side information.
- Bit-correlation/dependence plots.
- Guessing-attack success-versus-budget plots and per-user summaries.
- A go/no-go finding on whether behavior alone can plausibly act as a cryptographic secret source.

**Expected qualitative observation:** do not assume high entropy. A low or uncertain entropy estimate is a valid and important result. If entropy is inadequate, QPriv-ZTA should not claim that behavioral data alone supplies a strong cryptographic key; the device-held secret must remain an essential independent factor, and the behavioral signal may serve primarily as continuous-presence evidence.

---

# E4 — Helper-Data Leakage

## 1. Experiment Aim & Objective

**Aim:** Evaluate what an attacker can infer about the enrolled behavioral representation when the helper data and other server-stored information are exposed.

**Objectives:**
- Estimate the additional information exposed by helper data `P` and commitment `C`.
- Measure template/feature inference and offline guessing performance with and without helper data.
- Test whether multiple enrolments or re-enrolments create cumulative leakage or cross-enrolment linkability.
- Validate the database's actual stored fields against the threat model.

## 2. How to Perform — Step-by-Step Guide

**Software:** Python, NumPy, pandas, scikit-learn, SciPy and the same BCH implementation used in E2.

1. Create a clean attack dataset from the frozen enrolment/test split. Prepare separate attacker views: (A) auxiliary behavioral data only, (B) auxiliary data plus public quantizer `Q`, (C) helper data `P`, (D) `P` plus commitment `C` and all metadata the server stores. Do not give the attacker `c` or device secret `s` unless a scenario explicitly says so.
2. Establish the baseline attack without helper data. Train a feature/template inference or guessing model using the attacker's allowed auxiliary data. Record success rate, rank/guess count and confidence.
3. Repeat the attack after revealing `P`. Compare reconstruction/inference performance with the baseline. If `Q` is normally stored server-side, include it in the attacker view; if the design keeps `Q` local, do not pretend it is public, but run a separate sensitivity scenario where it is exposed.
4. Repeat with `P` and `C`. For a commitment such as `C = Poseidon(c || s)`, explicitly distinguish an attacker who lacks `s` from one who has compromised `s`; a hash commitment does not magically add entropy to a low-entropy source.
5. Test multiple helper records. Generate two independent enrolments for the same user using fresh random codewords and helper data. Compare `P1` and `P2` and evaluate whether an attacker can link them as belonging to the same user. Repeat with different users as negative pairs.
6. Test whether repeated records expose algebraic or statistical relationships. For the code-offset design, explicitly inspect the XOR relation between two helper strings and report whether the observed relation provides a useful linkage signal under your construction.
7. Compare empirical guessing rank/success and the entropy estimator from E3 before and after helper-data disclosure. Use the same estimator and attack budget for a fair comparison.
8. Run the analysis separately for one helper record and multiple helper records. Do not average away the worst-case leakage.
9. Save only pseudonymized record IDs and attack outcomes. Never export recovered templates or raw biometric values in the public result files.

**Readings to record:** attacker view/scenario; number of helper records; commitment construction; baseline and exposed-data attack success; guess rank/budget; estimated conditional entropy; linkability AUC/accuracy; false-link rate; per-user variation.

## 3. Expected Output and Result

- Leakage comparison table for baseline, `P`, `P + C`, `P + C + Q`, and multiple-record scenarios.
- Cross-enrolment linkability results and confusion matrix/ROC curve.
- A clear statement of the fields an attacker can access and the residual leakage observed.

**Expected qualitative observation:** disclosure of helper data may reveal information; the experiment must measure it rather than assume it is harmless. Lower inference/guessing after exposure is desirable, but any measurable leakage or linkability must be reported. If repeated helper data is linkable, the design may require re-enrolment controls, domain separation or a different helper-data strategy.

---

# E5 — ML-KEM Benchmark

## 1. Experiment Aim & Objective

**Aim:** Measure the computational and communication cost of the ML-KEM key-establishment operations used by QPriv-ZTA.

**Objectives:**
- Benchmark key generation, encapsulation and decapsulation for ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
- Measure key/ciphertext/shared-secret sizes and operation failure rates.
- Compare latency and resource use under the same hardware/software configuration.

## 2. How to Perform — Step-by-Step Guide

**Software:** Open Quantum Safe `liboqs` C library and `liboqs-python` binding, Python, `time.perf_counter_ns`, pandas and psutil. Record the exact liboqs release/commit and enabled algorithm names.

1. Build/install `liboqs` and its Python binding using the official Open Quantum Safe instructions. Confirm that the implementation reports the standardized mechanism names for ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
2. Run a known-answer or round-trip correctness test before timing: generate a key pair, encapsulate to the public key, decapsulate using the secret key, and assert that both parties derive identical shared secrets.
3. For each parameter set, perform a warm-up batch (for example, 50 operations) that is excluded from reported timings.
4. Run at least 1,000 measured iterations per operation and parameter set, or report the actual number if the machine cannot complete that count. Use a fresh key pair or document the reuse policy for each encapsulation/decapsulation test.
5. Measure key generation, encapsulation and decapsulation separately with a monotonic high-resolution timer. Do not include file I/O or console printing inside the timed region.
6. Record public-key length, secret-key length, ciphertext length and shared-secret length from the implementation. Verify that these sizes match the selected standard parameter set/library implementation.
7. Record process CPU and peak/average memory where practical. Measure throughput by running a separate fixed-duration or batch test; do not infer throughput from one best-case operation.
8. Repeat the benchmark at the same CPU power/performance profile and with other heavy applications closed. Run multiple independent batches to expose variation.
9. Save one row per measured operation to `results/raw/E5_mlkem.csv`; calculate median, P95, minimum, maximum and standard deviation in the processed output.

**Readings to record:** parameter set; operation; iteration; duration; public/secret key sizes; ciphertext size; shared-secret size; success/failure; CPU and memory; library version; compiler/build options.

## 3. Expected Output and Result

- ML-KEM operation timing table for all tested parameter sets.
- Key/ciphertext/shared-secret size table.
- Latency distribution plots and correctness-test log.

**Expected qualitative observation:** larger parameter sets generally trade additional data/computation for a different security-strength profile, but the actual timing order must be measured on the target system. All valid encapsulation/decapsulation pairs should derive matching shared secrets. Any mismatch or decapsulation error must be investigated before reporting performance.

---

# E6 — ML-DSA Benchmark

## 1. Experiment Aim & Objective

**Aim:** Measure the computational and communication overhead of ML-DSA signatures used to authenticate the KEM key descriptor and relevant protocol metadata.

**Objectives:**
- Benchmark key generation, signing and verification for ML-DSA-44, ML-DSA-65 and ML-DSA-87.
- Measure public-key and signature sizes.
- Confirm valid signatures verify and modified messages/signatures are rejected.

## 2. How to Perform — Step-by-Step Guide

**Software:** Open Quantum Safe `liboqs` and `liboqs-python`, Python, high-resolution timing, pandas and psutil.

1. Confirm that the installed library exposes ML-DSA-44, ML-DSA-65 and ML-DSA-87. Record the exact algorithm names and build version.
2. Generate a test key pair for each parameter set. Create a fixed protocol descriptor containing the server identity, ephemeral ML-KEM public-key hash, key ID, algorithm/parameter-set identifier, protocol version, validity interval and a fresh challenge/session identifier.
3. Sign the descriptor using ML-DSA. Verify the signature using the corresponding public key. Confirm that verification succeeds for an unchanged message.
4. Change one field in the descriptor (for example, the KEM public-key hash or protocol version) and confirm that verification fails. Also test a modified signature and a signature made by an unrelated test key.
5. Perform a warm-up batch. Then run at least 1,000 iterations per parameter set for key generation, signing and verification. Exclude warm-up operations from the reported timings.
6. Time the three operations separately. Record the exact message length and ensure each parameter set signs the same logical descriptor content.
7. Record public-key and signature lengths. Measure throughput and CPU/memory in separate runs if needed.
8. Repeat independent batches and calculate median/P95 and dispersion. Do not mix hardware or build versions in one aggregate.
9. Export the raw data and test logs.

**Readings to record:** parameter set; operation; iteration; duration; public-key bytes; signature bytes; message bytes; valid/invalid verification result; library version; CPU and memory.

## 3. Expected Output and Result

- ML-DSA key-generation/signing/verification timing table.
- Public-key and signature size comparison.
- Positive and negative signature-verification test log.

**Expected qualitative observation:** valid descriptors should verify, while modified descriptors, signatures or keys should fail verification. Do not assume which parameter set is fastest; report the measured trade-off between signature size and operation cost.

---

# E7 — Zero-Knowledge Proof (ZKP) Benchmark

## 1. Experiment Aim & Objective

**Aim:** Determine whether the selected ZKP backend can implement the QPriv-ZTA proof relation at a practical cost.

**Objectives:**
- Implement a circuit that checks the selected code-offset/fuzzy relation, commitment and context binding.
- Measure circuit size, setup time, witness generation, proof generation, verification, proof/key sizes and memory.
- Verify that modified public inputs or invalid witnesses do not produce an accepted proof.
- Identify the cost and trust assumptions of the chosen proof backend.

## 2. How to Perform — Step-by-Step Guide

**Software:** Circom 2.x, `snarkjs`, Node.js, Python for generating test vectors and analysing results. If using Groth16, document the trusted-setup process and curve/backend exactly.

1. Freeze the exact proof statement before coding. For the verify-not-decode reference relation, document the public inputs and private witness. A typical private witness contains the fresh bit-string `w'`, codeword `c`, device secret `s`, error vector `e`, and helper data `P` where required. Public inputs should include the commitment/reference hash, fresh nonce, session ID, resource identifier, KEM transcript digest and protocol tag. Finalize the exact list with the supervisor/team.
2. Write down the intended constraints before writing Circom. At minimum, the circuit should enforce: (a) the BCH codeword validity relation such as `H · c = 0` over GF(2); (b) `e = w' XOR P XOR c`; (c) Hamming weight of `e` is at most `t`; (d) the expected helper-data hash/commitment is correct; and (e) the output/tag binds the commitment and current nonce/session/resource/transcript. Use domain-separated hashing and an unambiguous encoding for every public field.
3. **Do not claim that the circuit executes the BCH decoder** if the decoder is run locally outside Circom. In this verify-not-decode approach, the circuit verifies the codeword and distance conditions for a witness. The client must not retain the recovered codeword after enrolment; otherwise the proof may collapse to proof of possession of a stored value rather than evidence of reconstruction from a fresh sample.
4. Generate test vectors in Python for: (a) valid enrolled word; (b) valid fresh word within distance `t`; (c) a word outside distance `t`; (d) invalid BCH codeword; (e) wrong device secret; (f) changed nonce/session/resource/transcript; and (g) corrupted helper data.
5. Compile the Circom circuit and save the compiler version and circuit source hash. Use `snarkjs` to inspect the R1CS information and constraint count. Record public/private signal counts and the exact circuit parameters.
6. Run the setup flow required by the chosen backend. For Groth16, document the powers-of-tau file, circuit-specific phase-2 setup, contributors/ceremony procedure, hashes and verification checks. Do not treat an un-contributed or unsafe setup artifact as production-ready. Any circuit change requires the appropriate new setup/key generation.
7. Generate witnesses and proofs for valid test vectors. Measure witness generation and proof-generation time separately. Measure proof verification separately. Check memory and proof/proving-key/verification-key sizes.
8. Verify all valid proofs. Then alter one public input at a time (nonce, session ID, resource, transcript digest, commitment) and confirm verification fails. Try invalid witness cases and confirm that a proof is not produced or verification rejects it.
9. Repeat for different BCH settings/code lengths if those are part of the study. Record how constraints and proving time scale with `n` and `t`.
10. If time allows, create a separate comparison with a transparent-setup backend such as PLONK. Do not combine PLONK and Groth16 readings in one row; report them as distinct systems with distinct setup/security assumptions.
11. Export the circuit source, R1CS metadata, setup metadata, test vectors without secrets, raw timing CSV and proof test results. Never publish proving witnesses containing real device secrets or private biometric data.

**Readings to record:** backend; curve; Circom/snarkjs versions; circuit Git hash; BCH `[n,k,d]` and `t`; constraint count; public/private signal count; setup time; witness time; prove time; verify time; proof bytes; proving/verification key bytes; peak memory; valid/invalid test outcomes.

## 3. Expected Output and Result

- A compiled circuit and a written proof statement.
- Constraint count versus code parameters.
- Setup, witness, proving and verification timing table.
- Proof and key size table; memory usage; valid/invalid proof test log.

**Expected qualitative observation:** valid witnesses and matching context should verify; tampered context or invalid reconstruction relations should fail. The key research result is whether the exact relation is practical at the chosen input size. A large circuit or impractical proving time is a valid negative result. If Groth16 is used, state clearly that the proof layer is classical and requires a circuit-specific trusted setup.

---

# E8 — Replay Attack Evaluation

## 1. Experiment Aim & Objective

**Aim:** Verify that a previously valid proof or authentication message cannot be reused to authenticate a different epoch, session or resource.

**Objectives:**
- Test nonce freshness and single-use enforcement.
- Test cross-epoch, cross-session and cross-resource replay.
- Test duplicate submission under the same challenge and expired challenges.
- Identify verifier-state or replay-window implementation errors.

## 2. How to Perform — Step-by-Step Guide

**Software:** Python, pytest, the QPriv-ZTA client/verifier prototype, and the local test database/state store. Use a test environment only.

1. Start the local verifier/PEP with replay logging enabled. Ensure each challenge contains a unique nonce, session ID, resource identifier and expiry/validity policy.
2. Complete one valid authentication epoch and save the exact protocol message/proof packet as a test artifact. Do not save private witness material or secrets.
3. Submit the exact packet a second time under the same challenge. Record whether the verifier rejects it as already used.
4. Start a new epoch with a new nonce and replay the old proof unchanged. Record acceptance/rejection.
5. Start a new session and replay the proof from the old session. Repeat with a different resource identifier.
6. Modify one context field at a time—nonce, session ID, resource, epoch/counter or transcript digest—while retaining the original proof. The proof should not verify for altered public context.
7. Wait until a challenge expires, then attempt to submit its previously valid proof. Record the verifier's expiry handling.
8. Repeat each replay case enough times to establish a stable result (for example, 100 attempts per case) and include a unique run/trial ID. Do not count repeated trials as independent users.
9. Inspect the verifier's used-nonce store, expiry check and state transition logic. Confirm that a nonce is marked consumed atomically after successful verification to avoid duplicate races.
10. Save the acceptance/rejection matrix and verifier logs. Include the exact replay category for every trial.

**Readings to record:** replay category; original/current nonce; session/resource/epoch relation; expiry status; number of attempts; accepted count; rejected count; replay success rate; verifier-state errors; time to reject.

## 3. Expected Output and Result

- Replay test matrix for same-challenge duplicate, cross-epoch, cross-session, cross-resource and expired-nonce cases.
- Acceptance/rejection counts and replay-success rate per case.
- Verifier-state log showing nonce creation, consumption and expiry.

**Expected outcome:** all replay attempts that violate freshness, single-use or context binding should be rejected. The target for replay success is zero. Any accepted replay is a security defect to investigate, not a result to explain away.

---

# E9 — Input Injection Evaluation

## 1. Experiment Aim & Objective

**Aim:** Evaluate whether synthetic or replayed behavioral events injected into the client input path can pass the behavioral authentication process.

**Objectives:**
- Separate random input, population-average mimicry, victim-statistics-informed mimicry and replayed genuine input.
- Test the boundary between cryptographic proof freshness and actual human/input-origin assurance.
- Determine whether the client capture path has integrity controls or attestation.
- Report residual risks honestly; a ZKP does not by itself prove that a human generated the input.

## 2. How to Perform — Step-by-Step Guide

**Software:** Python, the local test client, approved synthetic event generator/replay harness, pytest, and optional OS-level event tools. Perform only in the team's isolated test environment and only against the test client.

1. Document the capture boundary: where raw events enter the client, which component constructs the feature vector, where quantization occurs, and whether a trusted capture agent or platform attestation exists.
2. Establish a natural-input baseline using genuine test participants or the benchmark-derived feature samples. Record normal authentication outcomes and capture logs.
3. **Case A — Random input:** generate random but syntactically valid timing/event sequences within plausible application limits. Feed them through the same documented capture path and record acceptance/rejection.
4. **Case B — Population-average mimicry:** generate events using population-level timing statistics, without target-user-specific information. Record authentication outcomes.
5. **Case C — Victim-statistics-informed mimicry:** using only the declared attacker knowledge (for example, a limited public/previously observed feature profile), generate synthetic samples intended to approximate the target user's timing profile. Keep the attacker training data separate from the target test samples and record exactly what information the attacker was given.
6. **Case D — Replayed genuine input:** replay an already captured genuine event sequence through the client event boundary during a new authentication epoch. Use a fresh server nonce so this test isolates input-origin assurance rather than reusing an old proof packet.
7. Repeat each case using the same frozen authentication threshold and fuzzy/ZKP settings. If a trusted capture/attestation component exists, repeat with it enabled and disabled as a separate configuration.
8. Record whether each injected sample passes feature validation, behavioral matching, fuzzy reconstruction, proof generation, proof verification and final policy decision. A failure at one stage must not be recorded merely as a generic “rejected.”
9. Use a controlled number of trials per class (for example, 100 or more where the data generator permits). Include a genuine baseline and report false alarms separately from attack acceptance.
10. Save injection type, attacker knowledge, generator seed, test path and stage-wise outcomes. Do not claim that cryptography blocks synthetic input unless the test demonstrates it.

**Readings to record:** injection class; attacker knowledge; trusted-capture setting; attempts; feature-validation pass rate; reconstruction pass rate; proof pass rate; final acceptance rate; false alarms; failure stage; notes on input-origin controls.

## 3. Expected Output and Result

- Attack-class comparison table and acceptance-rate chart.
- Stage-wise breakdown identifying whether injection passes capture, feature, fuzzy, proof or policy checks.
- Explicit statement on the protection provided by the current capture path.

**Expected qualitative observation:** random and population-average samples may be rejected if the behavioral classifier and fuzzy threshold are discriminative. Victim-informed mimicry may be more difficult to reject. Replayed genuine events may pass if the client has no trustworthy liveness or input-origin mechanism. If that occurs, report it as a residual risk: fresh nonces stop old proof replay but do not prove that a fresh event stream was produced by a live human.

---

# E10 — Database Compromise Evaluation

## 1. Experiment Aim & Objective

**Aim:** Evaluate what an attacker can recover or impersonate after obtaining the complete server-side QPriv-ZTA registration record.

**Objectives:**
- Simulate compromise of helper data, commitments, public keys, account metadata and protocol parameters.
- Test offline feature/secret guessing under explicit attacker knowledge.
- Compare the result when the device-held secret is unavailable versus separately compromised.
- Measure whether the two-factor commitment meaningfully limits the database-only attacker under the observed entropy/leakage.

## 2. How to Perform — Step-by-Step Guide

**Software:** Python, the fuzzy/commitment implementation, the same BCH library and ZKP test verifier. Use only synthetic/test accounts and test secrets.

1. Create a test database with the exact fields the proposed server stores. At minimum, include the helper data or helper-data hash, commitment `C`, quantizer metadata if it is server-visible, public keys, parameter identifiers and account pseudonym. Do not place client-only secret `s`, raw samples or private keys in this database.
2. Export a copy of the server database and label it as the attacker's compromised view. Hash the dump and record all fields included. This is the attacker input for the primary scenario.
3. **Scenario 1 — Database only:** give the attacker the full server record but not the device secret, raw behavior or client private key. Allow the attacker to use the published algorithms and auxiliary/population data permitted by the threat model.
4. Attempt offline guessing/template inference using the attack methods from E3/E4. Record which guesses can be tested against available public data and which cannot be verified because the device secret is missing. Do not pretend the attacker can check a guess against `C = Poseidon(c || s)` without the corresponding `s` or another verification oracle.
5. **Scenario 2 — Database plus device-secret compromise:** provide the test device secret `s` as an explicitly stronger attacker scenario. Run the same guessing and commitment-check process. This demonstrates the security value and the failure boundary of the device-held factor.
6. **Scenario 3 — Database plus public protocol artifacts:** include the ML-DSA public key, KEM metadata, proof verification key and public circuit. Test whether these public artifacts alone enable recovery or proof forgery. Public verification data must not be misclassified as a secret.
7. Attempt to construct an authentication proof without the valid reconstructed codeword/device secret. Record whether proof generation is possible and whether the verifier accepts it. Separate proof-generation failures from verifier rejection.
8. Report guessing budget, success rate, recovery time, number of candidate guesses, whether `s` was present, and whether the attempt achieved a valid impersonation.
9. Repeat with low-entropy/synthetic deliberately weak device secrets only as a negative control, clearly separated from the properly generated device-secret scenario. Do not use real user device secrets.
10. Preserve the database dump and attack logs only in the restricted experiment folder. Remove any test secrets from shared output before publication.

**Readings to record:** attacker scenario; database fields exposed; whether `s` is available; attack model; guess budget; candidate count; feature/secret recovery; commitment check success; proof generation/verification outcome; impersonation success; time and compute cost.

## 3. Expected Output and Result

- A scenario table comparing database-only, database-plus-device-secret and database-plus-public-artifacts.
- Guessing/recovery/impersonation success rates and attack-cost measurements.
- Explicit account of what the database-only attacker can and cannot verify.

**Expected qualitative observation:** the device-held high-entropy secret should make database-only offline guessing substantially harder if it is genuinely independent and remains unavailable. If compromise of `s` changes the outcome, report that boundary. If behavior entropy is low, do not claim that the commitment/hash makes it high entropy. If the server stores more fields than the threat model anticipated, update the model and rerun.

---

# E11 — Key Substitution Evaluation

## 1. Experiment Aim & Objective

**Aim:** Determine whether a network attacker can substitute or downgrade the verifier's ephemeral ML-KEM public key without being detected by the client's ML-DSA authentication checks.

**Objectives:**
- Test authentication of the ephemeral KEM key descriptor.
- Measure rejection of modified keys, key IDs, server identity, algorithm parameters, signatures and protocol versions.
- Test stale keys, certificate/trust-anchor handling and legitimate key rotation.
- Confirm that signature verification is mandatory before encapsulation.

## 2. How to Perform — Step-by-Step Guide

**Software:** Python, `liboqs-python`, the QPriv-ZTA handshake prototype, ML-DSA implementation and pytest. Use test certificates/keys only.

1. Implement the normal handshake: verifier creates an ephemeral ML-KEM key pair and a descriptor containing server identity, key ID, KEM algorithm/parameter set, public-key hash, protocol version and validity interval. The verifier signs the canonical descriptor using its trusted ML-DSA signing key.
2. Configure the client with the expected trust anchor or pinned verifier public key. Confirm a legitimate signed descriptor verifies and the client proceeds to encapsulation.
3. **Test A — Public-key replacement:** replace the KEM public key but retain the original signature. The client should reject the descriptor.
4. **Test B — Attacker signature:** replace the key and sign the descriptor with an attacker-controlled ML-DSA key that is not trusted by the client. The client should reject it.
5. **Test C — Missing/stripped signature:** remove the signature or signature algorithm field. The client should fail closed and must not perform encapsulation.
6. **Test D — Metadata substitution:** change key ID, server identity, parameter set, validity interval or protocol version while leaving the original signature. Record whether verification fails.
7. **Test E — Downgrade:** alter the negotiated protocol/algorithm version to a disallowed or weaker option. Confirm the client rejects unapproved downgrade attempts. Record the configured minimum protocol/security policy.
8. **Test F — Stale/expired key:** present a descriptor outside its validity window or from a revoked/stale test key. Confirm the client checks validity and trust status.
9. **Test G — Legitimate rotation:** sign a new ephemeral key descriptor using the trusted server identity/key and verify that the client accepts only according to the predeclared rotation policy.
10. In every case, record whether encapsulation occurred, whether both parties derive matching secrets, and whether the client accepted the server identity. Also test ciphertext tampering separately if it is part of the handshake implementation.
11. Run each test at least 100 times or until all deterministic cases have been fully exercised. Save test IDs and client/server logs.

**Readings to record:** case ID; descriptor field changed; trusted/untrusted signer; signature present/valid; key/parameter accepted; encapsulation initiated; handshake success; downgrade accepted; stale key accepted; legitimate rotation outcome.

## 3. Expected Output and Result

- Attack matrix for key replacement, attacker signature, missing signature, metadata substitution, downgrade, stale key and rotation.
- Signature-verification and handshake acceptance/rejection counts.
- Logs showing that the client authenticates the descriptor before encapsulation.

**Expected outcome:** a descriptor not authenticated by the pinned/certified ML-DSA trust anchor should be rejected, and the client should fail closed when the signature is missing or invalid. A legitimate key rotation should succeed only under the documented trust policy. Any accepted untrusted key substitution is a critical protocol defect.

---

# E12 — Ablation Study

## 1. Experiment Aim & Objective

**Aim:** Determine the contribution and computational cost of each major QPriv-ZTA component by comparing the complete framework with controlled variants in which one component is removed or replaced.

**Objectives:**
- Measure the impact of fuzzy reconstruction, ZKP, PQC, device-held secret and freshness/context binding.
- Separate security/privacy benefits from performance overhead.
- Identify components that materially improve the system and components that create unacceptable cost.

## 2. How to Perform — Step-by-Step Guide

**Software:** All software used in E1–E11, the integrated QPriv-ZTA prototype, pandas, SciPy and Matplotlib.

1. Freeze the full system configuration and verify that all components pass their unit tests. The full version is the reference row for every comparison.
2. Create separate configuration flags or branches for each ablation. Change only one component at a time; keep dataset, splits, thresholds, attack budgets, hardware and repetition counts identical.
3. **Full QPriv-ZTA:** behavioral matching + fuzzy reconstruction + context-bound ZKP + ML-KEM/ML-DSA + device secret + nonce/session/resource/transcript binding + PDP/PEP.
4. **Ablation −FE:** replace fuzzy reconstruction with the declared classifier-only behavioral baseline. Measure change in FAR/FRR and privacy exposure. Do not call the modified system the same fuzzy-extractor protocol.
5. **Ablation −ZKP:** replace the proof exchange with a controlled direct-verification baseline: the client sends the quantized 31-bit sample `w'` (and only the extra values strictly required by the chosen verifier-side check), and the verifier performs the comparison/reconstruction check directly. Record exactly what the verifier receives and stores. Do not imply this variant has the same privacy property as the ZKP design.
6. **Ablation −PQ:** use a clearly labelled classical test-only comparison (for example, X25519 for key agreement and Ed25519 for signatures) or isolate/disable the PQC operations to measure the additional cost attributable to ML-KEM/ML-DSA. Never use this variant outside the isolated experiment. Report key/message sizes and timing; do not make a quantum-resistance claim for this variant.
7. **Ablation −device secret:** remove `s` from the commitment/proof relation in a test branch and repeat the relevant E10 database-compromise attack. Record whether low-entropy behavioral material becomes easier to guess or verify.
8. **Ablation −binding:** remove nonce/session/resource/transcript binding in a test branch and repeat E8 replay tests. This should expose why context binding is required.
9. Define the primary metric before running each variant: −FE (accuracy/reconstruction/privacy), −ZKP (verifier-visible data and proof cost), −PQ (latency and bytes), −device secret (database compromise), −binding (replay acceptance). Add CPU, memory and bandwidth where relevant.
10. Run the full and ablated variants using the same test inputs. Use separate result columns and retain all failed trials. Do not pool results across variants.
11. Calculate absolute and relative changes against the full system. Include user-bootstrap confidence intervals for behavioral metrics and repeated-run distributions for performance metrics.
12. Save a component/metric matrix explaining which experiment measures each component's contribution.

**Readings to record:** configuration ID; component removed; behavioral metrics; reconstruction metrics; data disclosed to verifier; proof sizes/times; KEM/signature times and bytes; attack acceptance rates; latency; CPU/RAM; bandwidth; confidence intervals.

## 3. Expected Output and Result

- Ablation comparison table and plots.
- A component-to-security/performance contribution matrix.
- Quantitative discussion of what is lost when each component is removed.

**Expected qualitative observation:** removing binding should increase replay vulnerability; removing the device secret may weaken resistance to database-only guessing; removing FE/ZKP may alter privacy and authentication behavior; removing PQC should change cryptographic cost and message sizes. These are testable expectations, not pre-filled results. If an ablation does not change the expected metric, explain why rather than claiming a benefit without evidence.

---

# E13 — End-to-End Latency

## 1. Experiment Aim & Objective

**Aim:** Measure the time and resource overhead of a complete QPriv-ZTA authentication cycle from verifier challenge issuance to final policy enforcement decision.

**Objectives:**
- Measure full enrolment, initial handshake and steady-state authentication-epoch costs separately.
- Identify which protocol stages dominate latency.
- Report P50/P95/P99 latency under controlled concurrency and network conditions.
- Determine whether repeated authentication is feasible for the target deployment scenario.

## 2. How to Perform — Step-by-Step Guide

**Software:** Integrated QPriv-ZTA prototype, Python high-resolution timers, pandas, psutil, pytest, `liboqs`, Circom/`snarkjs`, and optional Linux `tc netem` for network emulation.

1. Finalize the integrated client, verifier, PDP and PEP. Ensure the system uses the same frozen dataset features, BCH settings, ZKP circuit, ML-KEM/ML-DSA parameter sets and policy rules as the earlier experiments.
2. Define three timing scopes: (a) enrolment/registration; (b) initial session handshake; and (c) steady-state authentication epoch. Do not combine these into one unexplained number.
3. Add a monotonic high-resolution timestamp at the start and end of each stage: challenge issue, network send/receive, feature extraction, quantization, fuzzy decode/reconstruction, proof witness generation, proof generation, client signature, KEM operations, KDF, proof verification, ML-DSA verification, PDP decision and PEP response.
4. Measure KEM/ML-DSA operations that occur only at session establishment separately from operations repeated every epoch. Do not count initial key generation as per-epoch work unless the implementation really regenerates keys every epoch.
5. Run a warm-up sequence and exclude it from reported statistics. Then measure at least 1,000 steady-state epochs if feasible. If not feasible, report the actual count and why it was reduced.
6. Begin with one concurrent client/session. Then run predeclared concurrency levels (for example, 5 and 10 simultaneous clients) to measure queueing and contention. Use the same hardware and fixed workload for each run.
7. Run a local-network baseline. Then, if using network emulation, record the exact added one-way delay, packet loss and bandwidth settings. On Linux, `tc netem` can emulate delay/loss; keep the settings in the experiment config and remove them after the test.
8. Measure bytes sent and received per handshake and per authentication epoch. Record CPU and memory for client and verifier separately where possible.
9. Repeat the full run at least three times under the same configuration. Calculate P50/P95/P99 per stage and end-to-end, plus throughput and error/timeout rate.
10. Inspect outliers and failed epochs. Do not silently remove slow samples; state any exclusion rule before analysis.
11. Save raw timestamps and derived durations. Keep registration, handshake, steady-state epoch, network delay and queueing measurements separate in the final report.

**Readings to record:** stage start/end timestamps; operation durations; P50/P95/P99; request/response bytes; concurrency; network emulation parameters; CPU/RAM; success/timeout count; throughput; run ID and machine configuration.

## 3. Expected Output and Result

- Per-stage latency breakdown.
- Separate enrolment, handshake and steady-state epoch latency tables.
- P50/P95/P99 charts under each concurrency/network condition.
- Communication-size, CPU/RAM and throughput tables.

**Expected qualitative observation:** proof generation and verification, fuzzy reconstruction, and network delay may be important contributors; the actual bottleneck must be identified from the measurements. A system should not be called suitable for “real-time continuous authentication” solely because one average latency is low. Report tail latency, concurrency, error rates and the time required to collect a behavioral window.

---

## 1. Recommended execution order and go/no-go gates

Run the experiments in dependency order. The team can work on E5/E6 software setup in parallel with the behavioral work, but do not claim an integrated system before all required components are validated.

| Phase | Experiments | Gate before proceeding |
|---|---|---|
| 0. Preparation | Environment, dataset, split manifest, freeze sheet | All three members use the same data/configuration; no split leakage |
| 1. Behavioral feasibility | E1, E2 | Behavioural baseline and bit-string construction are reproducible; reconstruction trade-off is measured |
| 2. Privacy/entropy feasibility | E3, E4 | Entropy/guessing and helper-data leakage are reported honestly; revise design if source is too weak |
| 3. Cryptographic feasibility | E5, E6, E7 | Round-trip/signature tests pass; proof relation is frozen and circuit feasibility measured |
| 4. Security testing | E8, E9, E10, E11 | Freshness, input-origin boundary, DB exposure and key-authentication outcomes documented |
| 5. Integrated evaluation | E12, E13 | All variants are controlled; end-to-end measurements include all stages and errors |

**Important gate:** If E3/E4 show that the behavioral source has inadequate entropy or unacceptable helper-data leakage, do not continue claiming that behavior alone is a strong cryptographic key source. Revise the role of the behavior and retain the device-held secret as an independent factor. If E7 shows that the exact fresh-sample relation cannot be implemented or is too expensive, revise the protocol and report the revised construction accurately.

## 2. Results recording template

Use one separate raw CSV per experiment. The following is a minimum summary template for the final report:

| Experiment | Primary metric(s) | Raw file | Main table/figure to create |
|---|---|---|---|
| E1 | FAR, FRR, EER, ROC-AUC | `E1_scores.csv` | Per-user accuracy table; ROC/DET curves |
| E2 | Genuine reconstruction, impostor reconstruction, Hamming distance | `E2_reconstruction.csv` | Reconstruction versus code/`t` table; distance plot |
| E3 | Entropy estimates, guessing success/rank | `E3_entropy.csv` | Entropy/guessing table; dependence plot |
| E4 | Conditional leakage, attack/linkability success | `E4_leakage.csv` | Attacker-view comparison; linkability plot |
| E5 | KeyGen/Encaps/Decaps time and sizes | `E5_mlkem.csv` | Parameter-set benchmark table |
| E6 | KeyGen/Sign/Verify time and sizes | `E6_mldsa.csv` | Parameter-set benchmark table |
| E7 | Constraints, setup/prove/verify time, proof size, memory | `E7_zkp.csv` | Circuit and proof-cost table |
| E8 | Replay acceptance/rejection | `E8_replay.csv` | Replay-case matrix |
| E9 | Injection acceptance/detection by class | `E9_injection.csv` | Injection-class result table |
| E10 | Guessing/recovery/impersonation success | `E10_db_compromise.csv` | Attacker-scenario comparison |
| E11 | Key substitution acceptance/rejection | `E11_key_substitution.csv` | Attack matrix |
| E12 | Change in security/privacy/performance metrics | `E12_ablation.csv` | Component ablation table/plot |
| E13 | P50/P95/P99 per stage and end-to-end | `E13_latency.csv` | Latency breakdown and tail-latency chart |

For every experiment, include in the paper: (1) what was tested; (2) dataset/test-case count; (3) software/hardware and configuration; (4) measurement method; (5) results with uncertainty/dispersion; and (6) a short interpretation that says whether the observation supports or contradicts the relevant design claim.

## 3. Final checklist before sending readings for paper writing

- [ ] Dataset provenance, licence/terms and hash recorded.
- [ ] Subject IDs pseudonymized in public outputs.
- [ ] Enrolment/validation/test split manifest frozen and archived.
- [ ] No overlapping windows or test samples used in training/threshold selection.
- [ ] Feature columns, quantizer and BCH `[n,k,d], t` documented.
- [ ] Fuzzy reconstruction unit tests passed and raw failure counts retained.
- [ ] Entropy estimator assumptions and attack budgets documented.
- [ ] Helper-data exposure scenarios include every field actually stored by the server.
- [ ] ML-KEM and ML-DSA parameter sets and software versions recorded.
- [ ] ZKP public statement, witness, circuit hash, setup process and assumptions documented.
- [ ] Replay/injection/database/key-substitution attacks are run only in the isolated test environment.
- [ ] Ablations change one component at a time.
- [ ] End-to-end latency separates enrolment, handshake and steady-state epochs.
- [ ] Raw CSV/JSON logs, scripts, plots, seeds and Git commit saved.
- [ ] No expected value has been copied into the results as though it were measured.
- [ ] Negative findings and failed runs are retained for discussion.

## 4. Reference links for tools and dataset

1. Killourhy and Maxion, CMU Keystroke Dynamics Benchmark Dataset: https://www.cs.cmu.edu/~keystroke/
2. Open Quantum Safe `liboqs`: https://github.com/open-quantum-safe/liboqs
3. Open Quantum Safe `liboqs-python`: https://github.com/open-quantum-safe/liboqs-python
4. Circom documentation: https://docs.circom.io/
5. `snarkjs` documentation/repository: https://github.com/iden3/snarkjs
6. NIST FIPS 203 — ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
7. NIST FIPS 204 — ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
8. scikit-learn DET curve metric: https://scikit-learn.org/stable/modules/generated/sklearn.metrics.det_curve.html
9. pytest documentation: https://docs.pytest.org/en/stable/

---

**End of guide.** The experiment list remains E1–E13. The additional preparation controls and go/no-go gates are not extra numbered experiments; they are required reproducibility and feasibility checks for the 13 planned experiments.
