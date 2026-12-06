# QPriv-ZTA Experiments

Experiment harness for **QPriv-ZTA — Privacy-Preserving Behavioral Biometric Continuous Authentication for Zero Trust Architectures**.

This repository implements **Experiment E6: ML-DSA benchmark**, **Experiment E7: Groth16 verify-not-decode ZKP benchmark**, **Experiment E8: replay attack evaluation**, **Experiment E9: input-injection evaluation**, and **Experiment E10: database compromise evaluation**.

## E6 scope

E6 measures the standardized ML-DSA parameter sets through the Open Quantum Safe liboqs Python binding:

| Parameter set | NIST level | Public key | Secret key | Signature |
|---|---|---|---|---|
| ML-DSA-44 | 2 | 1,312 B | 2,560 B | 2,420 B |
| ML-DSA-65 | 3 | 1,952 B | 4,032 B | 3,309 B |
| ML-DSA-87 | 5 | 2,592 B | 4,896 B | 4,627 B |

For each parameter set the harness:

1. Generates a real ML-KEM-768 key pair and hashes the public key.
2. Builds a canonical JSON protocol descriptor containing server identity, ML-KEM public-key hash, key ID, signature algorithm, protocol version, validity interval, session ID and challenge ID.
3. Signs the descriptor with ML-DSA and verifies the signature.
4. Runs 50 warm-up and 1,000 measured iterations of key generation, signing and verification in batches of 250.
5. Runs 100 trials of each positive and negative verification case, including modified descriptor fields, a flipped descriptor bit, a flipped signature bit, a truncated signature, an appended signature byte, an unrelated signing key, an empty signature, an empty message and a truncated public key.

Timing covers one Python-visible liboqs call, measured with `time.perf_counter_ns()`; ctypes marshalling and returned-byte allocation are included. Garbage collection is disabled during timed loops and this is recorded in every raw row.

## Backend

- liboqs **0.16.0** built locally from tag `0.16.0` with MSVC 19.29 (Visual Studio 2019 Build Tools).
- liboqs-python **0.16.0.2**.
- Minimal build containing only ML-KEM-512/768/1024 and ML-DSA-44/65/87.
- No fallback signature library and no automatic replacement of unavailable algorithms. The adapter validates the local `oqs.dll` before importing the Python binding and refuses to let liboqs-python download a different build.

Recover the native build with:

```bat
scripts\build_liboqs.bat
```

The script requires Visual Studio 2019 Build Tools at its default installation path and `cmake`/`ninja` on `PATH` (the repository virtual environment provides both).

## Setup

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-build.txt
.venv\Scripts\python.exe -m pytest
```

## Run E6

```powershell
.venv\Scripts\python.exe scripts\run_e6.py --config configs\e6_config.yaml
```

Regenerate the processed tables, figures and report from the raw CSV without rerunning the benchmark:

```powershell
.venv\Scripts\python.exe scripts\summarize_e6.py --run-id <run_id>
```

Inspect the native backend without benchmarking:

```powershell
.venv\Scripts\python.exe scripts\check_liboqs.py
```

## E7 scope

E7 measures a Circom/snarkjs Groth16 proof for the verify-not-decode relation.
The client runs the BCH decoder locally; the circuit verifies that the private
witness contains a valid BCH codeword, that `e = w' XOR P XOR c` has weight at
most `t = 8`, and that the Poseidon commitment, helper-data hash and
context tag are correctly bound. The frozen code is the primitive binary
`[63,18,21]` BCH code over GF(2^6); the exact minimum distance 21 is checked by
exhaustive enumeration.

The circuit does **not** execute the decoder. Groth16 is classical and the
local setup is a research benchmark, not a production multi-party ceremony.
See `docs/zkp_statement.md` and `E7_REPORT.md` for the exact statement,
public/private split and limitations.

```powershell
# Compile, run the local Groth16 setup and the full benchmark
.venv\Scripts\python.exe scripts\run_e7.py

# Reuse the existing local setup
.venv\Scripts\python.exe scripts\run_e7.py --skip-setup

# Small smoke run
.venv\Scripts\python.exe scripts\run_e7.py --quick

# Regenerate the report from retained raw measurements
.venv\Scripts\python.exe scripts\summarize_e7.py --run-id <run_id>
```

## E8 scope

E8 evaluates replay resistance for an authentication packet carrying the frozen
E7 Groth16 proof. The repository did not contain a stateful client/verifier
protocol, nonce store or policy engine, so E8 supplies a **test-only stateful
verifier**: challenge records in SQLite, ordered policy checks, a persistent
snarkjs verification service, and atomic nonce consumption. It is a research
harness, not a production protocol.

All trials reuse one legitimate, fully public E7 packet. Epoch and counter are
envelope metadata checked by the verifier; they are not bound by the frozen E7
circuit. No private witness or device secret is loaded or stored. The
experiment runs 17 cases with 100 trials each, including duplicate, concurrent,
restart, cross-context, modified-field and expired-challenge cases.

```powershell
# Full replay evaluation (100 trials per case)
.venv\Scripts\python.exe scripts\run_e8.py

# Small smoke run
.venv\Scripts\python.exe scripts\run_e8.py --trials 2

# Regenerate the report from retained raw measurements
.venv\Scripts\python.exe scripts\summarize_e8.py

# Automated replay tests
.venv\Scripts\python.exe -m pytest tests\E8_replay_tests.py -q
```

## E9 scope

E9 evaluates input injection against the behavioural-authentication path while
keeping the frozen E7 BCH/Poseidon/Groth16 backend. The repository contained no
behavioural capture, feature-extraction, matcher or fuzzy-extractor
implementation, so E9 supplies a **test-only event-boundary pipeline**. Inputs
are constructed in-process as raw key-down/key-up events; no OS-level trusted
capture, platform attestation or liveness signal is evaluated.

The experiment uses five synthetic target accounts, 20 trials per account for
each of four injection classes and a genuine held-out control (500 attempts
total), with separate deterministic RNG streams for the auxiliary population,
enrolment, validation, victim leak, replay capture and held-out test data. The
behavioural threshold is calibrated only on each target's validation split.
Class A uses random syntactically valid timings; class B uses auxiliary
population statistics; class C uses a declared ten-sample victim profile; class
D replays previously captured genuine events under a fresh nonce and a newly
generated proof. All classes assume the attacker controls the event input while
the honest client retains the enrolment state and runs the prover; E9 does not
attempt to forge a Groth16 proof without the device secrets.

Every attempt records feature validation, behavioural match, BCH fuzzy
reconstruction, real Groth16 proof generation, proof verification, policy
decision and terminal failure stage. Failed attempts are retained. The measured
run found that classes A and B stop at the behavioural matcher, while classes C
and D pass the matcher and the full E7 proof pipeline. Those acceptances are
reported as victim-profile leakage and residual liveness/origin risk: proof
freshness does not establish that input came from a live human or a trusted
capture device. See `docs/capture_boundary.md` and `E9_REPORT.md`.

```powershell
# Full input-injection evaluation (500 attempts; requires E7 proving artifacts)
.venv\Scripts\python.exe scripts\run_e9.py --config configs\e9_config.yaml

# Small pilot with a separate seed and tagged outputs
.venv\Scripts\python.exe scripts\run_e9.py --targets 1 --trials 2 --seed 888001 --tag pilot

# Regenerate the summary, figure and report from retained raw measurements
.venv\Scripts\python.exe scripts\summarize_e9.py --config configs\e9_config.yaml

# Automated E9 tests
.venv\Scripts\python.exe -m pytest tests\E9_injection_tests.py -q
```

## Outputs

- `results/raw/E6_mldsa.csv` — measured trials; failed trials are retained.
- `results/raw/E6_warmup.csv` — warm-up trials (`reportable=false`).
- `results/raw/E6_descriptors.csv` — descriptor values, hashes and initial verification.
- `results/raw/E6_verification_tests.csv` — positive/negative verification log.
- `results/raw/E6_availability.csv` — algorithm availability and FIPS 204 size preflight.
- `results/raw/manifests/E6_run_<run_id>.json` — environment, library, config and code provenance.
- `results/processed/E6_summary.csv` — latency statistics.
- `results/processed/E6_summary_by_batch.csv` — per-batch stability.
- `results/processed/E6_sizes.csv` — measured object sizes.
- `results/processed/E6_verification_summary.csv` — verification outcomes per case.
- `figures/E6_latency_median.png`, `figures/E6_latency_distribution.png`, `figures/E6_sizes.png`.
- `E6_REPORT.md` — report generated from the measured CSV data.
- `results/raw/E7_zkp.csv` — E7 compile, setup, witness, prove, verify and negative-test rows.
- `results/raw/manifests/E7_run_<run_id>.json` — E7 environment, circuit, BCH, setup and vector provenance.
- `results/processed/E7_summary.csv` — E7 latency and size statistics.
- `figures/E7_latency.png` — witness/prove/verify latency comparison.
- `artifacts/e7/setup/verification_key.json` — public Groth16 verification key for the measured circuit.
- `results/raw/E7_proofs/` — public proofs and public-signal vectors for the valid and tampered cases; no witness data.
- `E7_REPORT.md` — E7 report generated from the measured CSV data.
- `results/raw/E8_replay.csv` — E8 per-trial replay outcomes, attempts, rejection stages and latencies.
- `results/raw/E8_packet.json`, `results/raw/E8_challenge.json` — public E8 packet and challenge record; no witness data.
- `results/raw/manifests/E8_run_<run_id>.json` — E8 environment, config, packet hashes, counts and security checks.
- `results/processed/E8_summary.csv` — E8 per-case replay summary and acceptance results.
- `figures/E8_reject_latency.png` — E8 median rejection latency by case.
- `E8_REPORT.md` — E8 replay report with limitations and security findings.
- `results/raw/E9_injection.csv` — E9 per-attempt injection outcomes and terminal stages; failed attempts retained.
- `results/raw/manifests/E9_run_<run_id>.json` — E9 environment, config, seed separation, artifact hashes, counts and checks.
- `results/processed/E9_injection_summary.csv` — E9 stage-wise and final acceptance summary by injection class.
- `figures/E9_attack_classes.png` — E9 stage-wise pass rates and terminal stages by injection class.
- `docs/capture_boundary.md` — E9 event boundary, data separation and assurance scope.
- `E9_REPORT.md` — E9 input-injection report with limitations and liveness findings.

## E10 scope

E10 evaluates database compromise of the QPriv-ZTA authentication server using
synthetic test accounts and test secrets only. The server-side storage model,
frozen by E7/E9, stores public values only: commitment `C`, helper hash `Hp`,
quantizer metadata, public parameters and the account pseudonym. The device
secret `s`, helper data `P`, codeword `c` and raw behavioural samples are never
stored on the server.

Three attacker scenarios are measured:

1. **Database only** — server record, no device secret. `C = Poseidon(c || s)`
   has no verification oracle without `s`, so no guess can be confirmed.
2. **Database + device secret** — server record plus the device-held test
   secret `s`. An offline brute-force over the 2^18 BCH(63,18,21) codewords
   recovers the enrolled codeword (breaking the commitment), but impersonation
   still requires the client-side helper data `P`, protected one-way by
   `helper_hash = Poseidon(P)`.
3. **Database + public protocol artifacts** — database plus ML-DSA public key,
   KEM metadata, ZKP verification key and public circuit. Public verification
   data is not secret and adds no recovery or forgery capability.

Central finding: losing the database alone (even with public artifacts) does
not compromise accounts. Losing the device secret breaks the commitment but
still does not enable impersonation without the helper data. Losing both (a
client-device compromise) is required for full impersonation. Attack success is
never fabricated; where a required secret is unavailable, the limitation is
recorded explicitly.

```powershell
# Full database-compromise evaluation (runs one 2^18 offline brute-force;
# requires E7 Poseidon bridge)
.venv\Scripts\python.exe scripts\run_e10.py --config configs\e10_config.yaml

# Regenerate the summary, scenario-comparison figure and report
.venv\Scripts\python.exe scripts\summarize_e10.py --config configs\e10_config.yaml

# Automated E10 tests
.venv\Scripts\python.exe -m pytest tests\E10_database_compromise.py -q
```

- `results/raw/E10_database_compromise.csv` — E10 per-account per-scenario compromise measurements; limitations recorded explicitly.
- `results/raw/database_dumps/E10_database_dump_<run>.json` — serialized server-side database dump (public fields only); no device secrets or private material.
- `results/raw/manifests/E10_run_<run_id>.json` — E10 environment, config, database dump hash, code hashes and manifest.
- `results/processed/E10_database_compromise_summary.csv` — E10 per-scenario compromise summary.
- `figures/E10_scenario_comparison.png` — E10 attack success by scenario.
- `E10_REPORT.md` — E10 database compromise report with limitations and conclusions.

## Integrity rules

- Measurements are never fabricated or hand-edited.
- Failed benchmark and verification trials remain in the raw CSVs and are summarised in the report.
- Unavailable algorithms are reported as unavailable, not as failed timings and not substituted.
- Secret keys, KEM secret keys and raw signature bytes are never written to logs or reports; only sizes and SHA-256 digests of public artefacts are recorded.
- Each run appends a new `run_id` block to the raw CSVs rather than editing earlier data.

## Repository layout

```text
configs/        frozen experiment configuration
scripts/        build, run, summarise and environment checks
src/qpriv_zta/  descriptor encoding, liboqs adapter, E6/E7 runners, protocol verifier, E8 replay analysis and E9 behavioural/injection harness
tests/          canonicalisation, crypto, schema, analysis and end-to-end tests
results/        raw and processed measurements
figures/        comparison graphs
logs/           native build log
vendor/         local liboqs source/build/install (ignored by Git)
```
