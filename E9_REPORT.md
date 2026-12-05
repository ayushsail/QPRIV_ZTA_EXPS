# E9 — Input-injection evaluation for QPriv-ZTA

- **Run ID:** `E9-20261205T154928Z-1f45cf`
- **Status:** `COMPLETED`
- **Measured:** 2026-12-05T15:49:31.927274Z to 2026-12-05T16:00:08.334099Z (636.4 s)
- **Host:** Windows 10 Pro 22H2 build 19045; Intel(R) Core(TM) i7-8550U CPU @ 1.80GHz; 7.9 GiB RAM
- **Toolchain:** Node 22.20.0, snarkjs 0.7.6
- **Design:** 5 synthetic accounts × 20 trials × 5 classes = **500 attempts**
- **Capture boundary:** in-process event boundary (test client); trusted capture = `False`

## 1. Executive summary

The genuine held-out control was accepted **100/100** (100.0%), with **0 false alarm(s)**. Class A (random syntactic) and class B (population-average) were accepted **0/100** and **0/100** respectively; both stopped at the behavioural matcher.

Class C (victim-profile mimicry) was accepted **100/100** (100.0%) and class D (replayed genuine events under a fresh nonce) was accepted **100/100** (100.0%). Those acceptances are the central E9 finding: a valid, freshly generated proof does not establish that the timing input originated from a live human or a trusted capture device. The proof layer did its job — every accepted proof verified against the fresh challenge — but neither the behavioural matcher nor the proof relation is a liveness mechanism.

## 2. Scope and what E9 does not test

The repository contains E6 descriptor signing, the frozen E7 commitment/Poseidon/BCH/Groth16 backend and the E8 replay verifier, but it contained no behavioural capture, feature extraction, quantization, behavioural matcher, fuzzy extractor or policy pipeline. E9 therefore implements and evaluates a **test-only event-boundary pipeline** around the real E7 proof backend. This report describes that implementation, not a production authenticator.

Injection occurs in-process at the event boundary: the experiment constructs raw key-down/key-up timestamps, and the test client extracts the frozen 63-dimensional dwell/flight vector. No operating-system input hook, trusted capture path, hardware attestation or platform integrity signal exists in this repository, and none is claimed. The negative result for classes A and B is a result about the synthetic behavioural matcher, not evidence that a deployed biometric or behavioural system would reject those attacks.

E9 is separate from E6–E8. It does not reuse E8 replay packets, does not modify the E7 circuit, and does not tune the authentication threshold on held-out test samples.

## 3. Pipeline and trust boundary

Each attempt traverses the following ordered stages. A failure at one stage prevents later stages from executing and is retained in the raw CSV with its terminal stage.

```
raw key events
  -> capture validation (ordering, finite timestamps, duration)
  -> feature extraction (32 dwell + 31 flight = 63 features)
  -> feature-range validation (frozen dwell/flight limits)
  -> behavioural match (standardised RMS distance <= threshold)
  -> quantization vs auxiliary population mean (63 bits)
  -> BCH(63,18,21) code-offset fuzzy reconstruction (t = 8)
  -> Poseidon commitment / helper-hash check
  -> Groth16 witness generation and proof generation (real E7 backend)
  -> Groth16 verification against the E7 verification key
  -> policy (enrolled commitment/helper hash + fresh challenge binding)
```

The behavioural threshold is calibrated **only** from each target's validation split (60 samples, p95 × 1.5). Enrolment uses 24 separate samples. Held-out test samples are generated from distinct RNG streams and are never used for thresholding, attacker fitting or configuration selection.

The nonce, session, resource, transcript and protocol tag are bound by the frozen E7 circuit and are fresh for every attempt. The epoch is envelope-level metadata only: the circuit does not bind it and the policy does not use it to prove input freshness. This is recorded as a residual gap rather than a cryptographic guarantee.

## 4. Threat model and attacker knowledge

| Class | Attacker knowledge | Input origin | Attempts |
|---|---|---|---|
| baseline | none (held-out genuine test-client samples) | genuine_test_client | 100 |
| A_random | frozen dwell/flight limits only | synthetic_injection | 100 |
| B_population_average | auxiliary population mean and covariance | synthetic_injection | 100 |
| C_victim_informed | limited victim profile: 10 leaked samples (mean/std) | synthetic_injection | 100 |
| D_replayed_genuine | previously captured genuine event sequence | replayed_genuine_capture | 100 |

Class A samples uniformly inside the accepted dwell/flight limits, so it is syntactically valid but behaviourally unrelated to any account. Class B samples from the auxiliary population mean and covariance; the target accounts are excluded from that population. Class C uses only a declared ten-sample victim leak to estimate a per-feature mean and standard deviation, with an independent RNG stream. Class D replays previously captured genuine event sequences and generates a new proof for the current nonce and challenge; no old proof is reused.

All four classes model an attacker who controls or supplies the event input, while the honest test client still holds the enrolment state and runs the E7 prover. E9 does **not** model a remote party forging a Groth16 proof without the device secrets; that would be a soundness attack on the proof system and is outside this experiment's scope. The finding is that an honestly generated proof can certify a synthetic or replayed input, because the statement describes the committed timing relation rather than the provenance of the input.

## 5. Data separation and frozen configuration

| Data stream | Purpose | Exposure to attacker |
|---|---|---|
| auxiliary population | population mean/covariance for B and quantization | class B only |
| target latent profile | generates enrolment, validation, leak and test streams | not exposed |
| enrolment split | enrolment mean and template bits | not exposed |
| validation split | behavioural threshold calibration | not exposed |
| victim leak split | class C mean/std estimate (10 samples) | class C |
| replay capture split | class D captured event pool | class D |
| held-out test split | baseline and attack samples used in measurement | never used for tuning |

| Parameter | Value |
|---|---|
| master seed | 20261205 |
| feature vector | 32 keys, 63 dwell/flight features |
| dwell range | 35.0–400.0 ms |
| flight range | 5.0–800.0 ms |
| BCH code | BCH(63,18,21) (t = 8) |
| proof system | Groth16 (BN254) via snarkjs |
| fresh nonce per attempt | True |
| epoch bound by circuit | False |
| trusted capture enabled | False |
| config SHA-256 | `a46a53c137200f943d4ef10ae441a1b84bee002afb3bdae657db93927fe45b9f` |

A pilot run with a separate seed exercised the real prover and verifier before the measured run. Its rows are not part of this dataset. The configuration above was frozen before the measured run; no measured sample was used to adjust the attacker, threshold or feature limits.

## 6. Results

### 6.1 Stage-wise outcomes

| Class | Attempts | Feature validation | Behavioural match | Fuzzy reconstruction | Proof generation | Proof verification | Final acceptance | False alarms | Terminal stages |
|---|---|---|---|---|---|---|---|---|---|
| baseline | 100 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100 (100.0%) | 0 | none=100 |
| A_random | 100 | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 (0.0%) | 0 | behavioral_match=100 |
| B_population_average | 100 | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 (0.0%) | 0 | behavioral_match=100 |
| C_victim_informed | 100 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100 (100.0%) | 0 | none=100 |
| D_replayed_genuine | 100 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100 (100.0%) | 0 | none=100 |

Rates are over all attempts in the class; conditional proof and reconstruction rates are retained in the summary CSV. A proof generation or verification rate of 0% for classes A and B means no proof was reached, not that a generated proof failed. Timing figures are medians over attempts that reached the stage.

The Wilson 95% interval for the baseline's 100/100 trial-level pass rate is 96.3%–100.0%. Because these trials repeat over five synthetic accounts, the interval describes trial-level resampling only and is not a confidence interval for a user population.

### 6.2 Proof and policy timings

| Class | Median prove (ms) | p95 prove (ms) | Median verify (ms) | Median pipeline (ms) | p95 pipeline (ms) |
|---|---|---|---|---|---|
| baseline | 1959.641 | 3294.010 | 70.210 | 2076.277 | 3690.476 |
| A_random | — | — | — | 0.500 | 0.727 |
| B_population_average | — | — | — | 0.638 | 0.948 |
| C_victim_informed | 1606.600 | 2626.783 | 57.950 | 1680.510 | 2767.871 |
| D_replayed_genuine | 1858.065 | 3817.049 | 71.086 | 1947.449 | 3943.081 |

![E9 attack-class comparison](figures/E9_attack_classes.png)

## 7. Findings by class

**Baseline (genuine held-out).** 100/100 attempts were accepted. 0 false alarm(s) were observed (0.0%), within the configured limit of 10%. This confirms that the test client, BCH reconstruction and E7 proof path work end-to-end for genuine event sequences.

**Class A (random syntactic).** 0/100 accepted. All attempts passed feature validation by construction and were rejected at the behavioural matcher. This demonstrates only that the matcher rejects timings drawn without account information; it does not demonstrate robustness to an adaptive attacker.

**Class B (population-average).** 0/100 accepted. Population-average timings remain far from the enrolled per-account profile, so the behavioural gate rejected every attempt. Excluding the target from the auxiliary population prevents direct leakage through the population estimate.

**Class C (victim-profile).** 100/100 accepted. A ten-sample leak was sufficient for the synthetic attacker to match the enrolled profile closely enough to pass the behavioural gate, reconstruct the BCH codeword and obtain a valid proof. The acceptance is a behavioural authentication failure caused by victim-profile leakage. Cryptographic proof validity is not a defence here: the proof correctly attests that the supplied timing bits are close to the enrolled template.

**Class D (replayed genuine events).** 100/100 accepted. The replayed events were previously captured genuine timings, so they passed the behavioural and fuzzy stages; the experiment then generated a **new** Groth16 proof for a fresh nonce, session, resource and transcript. Verification succeeded and the policy accepted. No proof was reused. This is the residual liveness/origin risk: proof freshness prevents proof replay but does not prove that a live human produced the input at authentication time.

## 8. Cryptographic proof freshness versus input origin

E9 separates two properties that are often conflated:

1. **Proof validity and freshness.** The E7 circuit proves that the private witness satisfies the BCH/commitment relation and that the public context (commitment, helper hash, nonce, session, resource, transcript, protocol tag) matches the statement. The server verification key rejects altered public signals or an invalid proof. A fresh nonce per attempt prevents a previously generated proof from being replayed under a new challenge.
2. **Input origin and liveness.** Nothing in the circuit or the proof establishes that the 63 timing bits came from a real keypress sequence by the enrolled human, from a trusted capture device, or from the current session. Class C shows that a party with a limited victim profile can synthesize inputs that pass the behavioural gate; class D shows that captured genuine events can be replayed under a fresh challenge and a newly generated proof. In both cases the proof is cryptographically valid and the acceptance is a policy/assurance gap, not a soundness break of Groth16 or Poseidon. The prover in these attempts is the honest test client operating on injected input; the attacker does not forge the proof.

The experiment therefore does **not** claim that cryptography prevents synthetic input. It demonstrates the opposite boundary: proof freshness is necessary but not sufficient for trustworthy behavioural authentication. Closing the gap requires an input-origin mechanism that the proof can bind — for example a trusted execution environment, hardware attestation of the capture path, or a liveness signal with its own threat model. Those mechanisms are outside this repository and were not evaluated.

## 9. Security and completeness checks

| Check | Result |
|---|---|
| all accepted proofs fresh | PASS |
| all accepted proofs verified | PASS |
| all attempts completed | PASS |
| false alarm rate within limit | PASS |
| no backend errors | PASS |
| no private material in results | PASS |
| population average rejected | PASS |
| positive control present | PASS |
| random syntactic rejected | PASS |

Backend errors: **0**. Accepted proofs without verification: **0**. Every accepted proof was bound to the attempt's fresh nonce, session and resource, and no device secret, witness, codeword, helper array or raw timing trace appears in the results tree.

## 10. Limitations

- No production behavioural authentication pipeline exists in the repository; the tested pipeline is a test-only event-boundary implementation.
- Inputs are injected in-process at the event boundary. No OS-level trusted capture, hardware attestation or platform integrity signal is evaluated.
- All timing data is synthetic. Five target accounts with repeated trials are not 100 independent users, and results do not estimate a population false-accept rate.
- The frozen E7 circuit binds commitment, helper hash, nonce, session, resource, transcript and protocol tag, but not the epoch or an input-origin signal.
- Proof freshness and validity are cryptographic properties. They do not establish that the input came from a live human or a genuine capture device.
- Victim-informed mimicry uses a declared 10-sample leak with an independent RNG stream; larger or differently biased leaks may change the behavioural match rate.
- The BCH code-offset construction has t=8 over 63 bits; observed timing noise produced far fewer than eight bit errors when the behavioural gate passed.
- The proving key and circuit WASM are E7 local build artifacts and are gitignored; a fresh clone needs the E7 setup before E9 proof stages can run.

## 11. Reproducibility

Prerequisites: Python virtual environment with project dependencies, Node.js 22 and the E7 proving artifacts (`qpriv_auth.wasm`, `qpriv_auth_final.zkey`, `verification_key.json`). The proving key and WASM are local E7 build products and are gitignored.

```powershell
$env:PYTHONPATH='src'
.venv\Scripts\python.exe scripts\run_e9.py --config configs\e9_config.yaml
.venv\Scripts\python.exe scripts\summarize_e9.py --config configs\e9_config.yaml
```

Artifacts for this run: raw CSV `results/raw/E9_injection.csv`, summary `results/processed/E9_injection_summary.csv`, figure `figures/E9_attack_classes.png` and this report. The run manifest under `results/raw/manifests/` records configuration, artifact, code and environment hashes.

## 12. Conclusion

E9 shows that a behavioural matcher with a frozen threshold rejects syntactically valid but uninformed synthetic input (classes A and B), while a limited victim profile (class C) and replayed genuine events under a fresh challenge (class D) can pass the matcher and the full E7 proof pipeline. The Groth16 proofs were valid and fresh in every accepted case; their validity does not certify input origin or human presence. The appropriate conclusion is that proof freshness and behavioural matching address different threats, and that the deployed system would need a separately justified trusted-capture or liveness mechanism before treating a successful proof as evidence of a live enrolled user.

