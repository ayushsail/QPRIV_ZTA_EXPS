# E7 — Groth16 benchmark for the verify-not-decode relation

- **Run ID:** `E7-20261204T184429Z-c63582`
- **Status:** `COMPLETED`
- **Measured:** 2026-12-04T18:44:29.944565Z to 2026-12-04T18:56:53.141007Z
- **Host:** Windows 10 Pro 22H2 build 19045; Intel(R) Core(TM) i7-8550U CPU @ 1.80GHz; 7.9 GiB RAM
- **Toolchain:** Circom 2.2.3, snarkjs 0.7.6, Node 22.20.0

## 1. What was proven

The prover knows a fresh 63-bit word `w'`, a valid BCH codeword `c`, helper data `P`, two 128-bit device-secret limbs `s_hi, s_lo`, and an error vector `e` such that:

```text
e          = w' XOR P XOR c
H * c      = 0                      (BCH parity check)
wt(e)      <= t = 8
commitment = Poseidon(DOMAIN_COMMIT, pack(c), s_hi, s_lo)
helper_hash= Poseidon(DOMAIN_HELPER, pack(P))
context_tag= Poseidon(DOMAIN_CONTEXT, commitment, helper_hash, nonce,
             session_id, resource_id, transcript_hi, transcript_lo, protocol_tag)
```

**Public inputs (9):** `commitment`, `helper_hash`, `nonce`, `session_id`, `resource_id`, `transcript_hi`, `transcript_lo`, `protocol_tag`, `context_tag`

**Private witness:** `w_prime[63]`, `helper_data[63]`, `codeword[63]`, `secret_hi`, `secret_lo`; `e[63]` is derived in-circuit.

The same statement and public/private split are frozen in `docs/zkp_statement.md`.

The circuit verifies the code-offset relation. It does **not** execute a BCH decoder. The client decodes `z = w' XOR P` locally and supplies the resulting codeword as a private witness. Because the frozen code has minimum distance 21 and `2t = 16 < 21`, at most one codeword lies within Hamming distance `t` of the received word, so the witness codeword is unique when it exists.

The proof does not establish that `w'` came from a live human, that the client is honest, or that the decoder ran correctly inside the circuit. A client that retains `c` and `s` can forge future proofs.

## 2. Frozen parameters and deviations

| Item | Frozen value |
|---|---|
| BCH code | `[63,18,21]` over GF(2^6) |
| Designed distance | 17 |
| Correction radius | `t = 8` |
| Primitive polynomial | x^6 + x + 1 (0x43) |
| Generator polynomial | `1011110011000010110101001010011101001111010101` (degree 45) |
| Parity-check form | [45, 63] `H = [P^T | I_45]` |
| Commitment | `C = Poseidon(DOMAIN_COMMIT, pack(c), s_hi, s_lo)` |
| Helper binding | `Hp = Poseidon(DOMAIN_HELPER, pack(P))` |
| Context binding | `T = Poseidon(DOMAIN_CONTEXT, C, Hp, nonce, session, resource, transcript_hi, transcript_lo, protocol_tag)` |
| Poseidon | circomlib 2.0.5 Poseidon over BN254 |
| Protocol tag | QPZTA-E7 |

**Deviation from the guide's `n = 31` suggestion.** The guide suggests starting from `[31,21,5]` or another `n = 31` code. None of the guide's `n = 31` BCH options with a useful message dimension reaches `t = 8`; the only primitive `n = 31` BCH code with designed distance 17 is the `[31,1,31]` repetition code, which leaves a one-bit message and cannot carry a 31-bit behavioural template. E7 therefore freezes the smallest primitive binary BCH code that supports `t = 8` with a non-trivial message dimension: `[63,18,21]` over GF(2^6). The generator polynomial, parity-check dimensions and row weights, and exact minimum distance 21 (by exhaustive enumeration of all `2^18` codewords) are recorded in the manifest.

**Deviation from the guide's baseline helper-data placement.** The guide's proposed baseline makes `P` public and `helper_hash` optional. E7 keeps `P` private and publishes `helper_hash = Poseidon(DOMAIN_HELPER, pack(P))`. This hides the helper data from the verifier while still binding it to the context tag. The trade-off is that the verifier cannot recompute `P` from the proof; it must trust the enrolled `helper_hash` value out of band.

**No repository implementation existed.** No BCH, fuzzy-extractor, commitment or authentication-protocol code was present in the repository, and the manuscript does not fix the `[n,k,d]` parameters or the commitment construction. The construction above is a documented E7 freeze, not a reproduction of pre-existing repository parameters.

**Epoch field.** The guide's proposed context includes an `epoch` field. E7 uses a 128-bit `nonce` and a 128-bit `session_id` for freshness and omits a separate `epoch` input. Adding it would change the circuit and invalidate the setup.

## 3. Circuit and R1CS

| Metric | Value |
|---|---|
| Circuit source | `circuits\qpriv_auth.circom` |
| Source SHA-256 | `6dcbc2b11a38a74dfd7084d28b48dae764b65436e060da6593414c7c6996c418` |
| Curve | bn-128 |
| Non-linear + linear constraints | 4235 |
| Wires | 4189 |
| Public inputs | 9 |
| Private inputs | 191 |
| Labels | 5837 |
| R1CS SHA-256 | `1dd828cfe2096de489fa8d8a9604e90421598bb1d4a555780f020deb4200419f` |
| WASM SHA-256 | `70e8a4ff5357811f8d4f9913453e7615d42bde99acb487d145eb7e8d5163914c` |

The measured constraint count is **4235**, not the manuscript's approximate 12,000. The circuit uses Circom 2.x templates for Poseidon, comparators and bit decomposition, plus generated XOR chains for the 45 BCH parity rows and the 63-bit error relation.

## 4. Setup provenance and trust assumptions

| Item | Value |
|---|---|
| Setup mode | local_single_machine |
| Powers-of-tau power | 13 |
| Powers-of-tau SHA-256 | `8588ebb11dc45e973cfc8311b0c00e5b7f6e5e01b25d44cc955fca8e875616c0` |
| Phase-2 contribution | E7 local phase-2 contribution |
| Contribution hash | `a483899ecd966c97e0293a4627999be7271eb5deca26e3a262e1fdad672abd924fb012b4fef5586f74bd2d6eb6d9c06e4f5d05b800399f206a89a5c6301bfd29` |
| Proving key SHA-256 | `59fd795310ad8e6541d09d5cbf9d7ef0e15ce453df02dd28a7e11e1bfc7d9803` |
| Proving key size | 2.05 MiB |
| Verification key SHA-256 | `57895e4eb3af0ebe9230cc19740f1b7a6626826702b64cbb620519e7e57ee2c4` |
| Verification key size | 4.3 KiB |
| Wrong-setup vk SHA-256 | `787c4b1b73fcaeb70bf60589d4b2199e9346b9c7b8312690aeaf16e06cccff98` |

The powers-of-tau file was generated locally with `snarkjs powersoftau new/contribute/prepare phase2` after the public download host returned HTTP 403. The phase-2 setup and one contribution were also run locally on one machine. This is a **research benchmark setup, not a production multi-party ceremony**: a single operator could have retained the toxic waste and could forge proofs for false statements, and the setup is circuit-specific. No ceremony transcript or independent attestation is available. Any change to the circuit, BCH matrix, Poseidon parameters, domain tags or public-input schema invalidates the proving and verification keys and requires a fresh setup. The verification key is committed; the proving key and toxic-waste material are not. Groth16 is a classical pairing-based proof system; it is **not** post-quantum secure.

## 5. Measurement protocol

Witness generation used 100 measured repetitions after 5 warm-ups; proof generation used 100 measured repetitions after 3 warm-ups; verification used 1000 measured repetitions after 20 warm-ups. Timings are in-process snarkjs calls measured with `process.hrtime.bigint()`; they exclude Node process startup but include the file reads that the snarkjs API performs for the proving key and witness. Rows from one in-process batch share that batch's completion timestamp; `duration_ms` is the per-iteration measurement. Peak RSS is the child process lifetime peak for each batch, reported on every row of that batch; it is not a per-iteration peak. The primary valid vector is `valid_enrolled`; `valid_fresh_within_radius` exercises the exact `t = 8` boundary.

## 6. Results

| Operation | n | Median | P95 | Mean | Min | Max | Proof size | Peak RSS |
|---|---|---|---|---|---|---|---|---|
| Circuit source generation | 1 | 264.23 ms | 264.23 ms | 264.23 ms | 264.23 ms | 264.23 ms | — | 3.3 MiB |
| Circom compilation | 1 | 8.00 s | 8.00 s | 8.00 s | 8.00 s | 8.00 s | — | 583.0 MiB |
| R1CS inspection | 1 | 1.82 s | 1.82 s | 1.82 s | 1.82 s | 1.82 s | — | 186.2 MiB |
| Powers-of-tau verification | 1 | 9.01 s | 9.01 s | 9.01 s | 9.01 s | 9.01 s | — | 390.8 MiB |
| Groth16 phase-2 setup | 1 | 8.15 s | 8.15 s | 8.15 s | 8.15 s | 8.15 s | — | 257.6 MiB |
| Phase-2 contribution | 1 | 4.46 s | 4.46 s | 4.46 s | 4.46 s | 4.46 s | — | 162.2 MiB |
| zkey verification | 1 | 9.15 s | 9.15 s | 9.15 s | 9.15 s | 9.15 s | — | 326.3 MiB |
| Verification-key export | 1 | 2.01 s | 2.01 s | 2.01 s | 2.01 s | 2.01 s | — | 151.5 MiB |
| Wrong-setup contribution | 1 | 4.36 s | 4.36 s | 4.36 s | 4.36 s | 4.36 s | — | 162.7 MiB |
| Wrong-setup vk export | 1 | 1.84 s | 1.84 s | 1.84 s | 1.84 s | 1.84 s | — | 151.5 MiB |
| Witness generation (valid enrolled) | 100 | 303.58 ms | 503.30 ms | 337.66 ms | 251.09 ms | 604.86 ms | — | 71.0 MiB |
| Witness generation (valid fresh within radius) | 100 | 651.16 ms | 1.08 s | 712.76 ms | 409.16 ms | 1.64 s | — | 71.1 MiB |
| Witness constraint check (valid enrolled) | 1 | 2.28 s | 2.28 s | 2.28 s | 2.28 s | 2.28 s | — | 186.0 MiB |
| Witness constraint check (valid fresh within radius) | 1 | 3.81 s | 3.81 s | 3.81 s | 3.81 s | 3.81 s | — | 187.3 MiB |
| Proof generation (valid enrolled) | 100 | 874.14 ms | 1.38 s | 989.45 ms | 705.83 ms | 4.46 s | 802 B | 438.4 MiB |
| Proof generation (valid fresh within radius) | 100 | 1.58 s | 2.78 s | 1.79 s | 1.00 s | 7.16 s | 807 B | 417.2 MiB |
| Proof verification (valid enrolled) | 1000 | 56.14 ms | 132.12 ms | 67.60 ms | 34.28 ms | 701.37 ms | 802 B | 172.7 MiB |
| Proof verification (valid fresh within radius) | 1000 | 45.42 ms | 391.08 ms | 99.33 ms | 25.70 ms | 2.83 s | 807 B | 173.4 MiB |
| Invalid witness rejection (invalid codeword) | 1 | 569.54 ms | 569.54 ms | 569.54 ms | 569.54 ms | 569.54 ms | — | 52.7 MiB |
| Invalid witness rejection (invalid corrupted helper data) | 1 | 712.44 ms | 712.44 ms | 712.44 ms | 712.44 ms | 712.44 ms | — | 57.2 MiB |
| Invalid witness rejection (invalid modified nonce) | 1 | 770.52 ms | 770.52 ms | 770.52 ms | 770.52 ms | 770.52 ms | — | 58.4 MiB |
| Invalid witness rejection (invalid modified resource) | 1 | 792.32 ms | 792.32 ms | 792.32 ms | 792.32 ms | 792.32 ms | — | 58.3 MiB |
| Invalid witness rejection (invalid modified session) | 1 | 749.91 ms | 749.91 ms | 749.91 ms | 749.91 ms | 749.91 ms | — | 58.8 MiB |
| Invalid witness rejection (invalid modified transcript) | 1 | 819.76 ms | 819.76 ms | 819.76 ms | 819.76 ms | 819.76 ms | — | 58.5 MiB |
| Invalid witness rejection (invalid outside radius) | 1 | 607.75 ms | 607.75 ms | 607.75 ms | 607.75 ms | 607.75 ms | — | 52.5 MiB |
| Invalid witness rejection (invalid wrong device secret) | 1 | 656.24 ms | 656.24 ms | 656.24 ms | 656.24 ms | 656.24 ms | — | 57.2 MiB |
| Verification control (valid enrolled control) | 1 | 1.83 s | 1.83 s | 1.83 s | 1.83 s | 1.83 s | 802 B | 146.1 MiB |
| Tampered public input (tampered public commitment) | 1 | 1.84 s | 1.84 s | 1.84 s | 1.84 s | 1.84 s | 802 B | 146.7 MiB |
| Tampered public input (tampered public context tag) | 1 | 1.84 s | 1.84 s | 1.84 s | 1.84 s | 1.84 s | 802 B | 146.9 MiB |
| Tampered public input (tampered public helper hash) | 1 | 1.78 s | 1.78 s | 1.78 s | 1.78 s | 1.78 s | 802 B | 146.5 MiB |
| Tampered public input (tampered public nonce) | 1 | 1.80 s | 1.80 s | 1.80 s | 1.80 s | 1.80 s | 802 B | 146.6 MiB |
| Tampered public input (tampered public protocol tag) | 1 | 2.33 s | 2.33 s | 2.33 s | 2.33 s | 2.33 s | 802 B | 146.2 MiB |
| Tampered public input (tampered public resource id) | 1 | 1.88 s | 1.88 s | 1.88 s | 1.88 s | 1.88 s | 802 B | 146.7 MiB |
| Tampered public input (tampered public session id) | 1 | 1.83 s | 1.83 s | 1.83 s | 1.83 s | 1.83 s | 802 B | 146.3 MiB |
| Tampered public input (tampered public transcript hi) | 1 | 1.80 s | 1.80 s | 1.80 s | 1.80 s | 1.80 s | 802 B | 146.5 MiB |
| Tampered public input (tampered public transcript lo) | 1 | 1.91 s | 1.91 s | 1.91 s | 1.91 s | 1.91 s | 802 B | 146.8 MiB |
| Tampered proof point (tampered proof point) | 1 | 1.81 s | 1.81 s | 1.81 s | 1.81 s | 1.81 s | 737 B | 146.3 MiB |
| Wrong setup (wrong setup vk) | 1 | 1.85 s | 1.85 s | 1.85 s | 1.85 s | 1.85 s | 802 B | 146.2 MiB |
| BCH parameter verification | 1 | 143.90 ms | 143.90 ms | 143.90 ms | 143.90 ms | 143.90 ms | — | — |

Witness generation: median 477.37 ms, P95 791.42 ms.
Proof generation: median 1.23 s, P95 2.08 s.
Verification: median 50.78 ms, P95 261.60 ms.
Serialized Groth16 proof: 802 B (802 bytes).

![E7 latency](figures/E7_latency.png)

## 7. Test vectors

| Case | Expected | Error weight | Codeword valid | Helper corrupted | Secret correct | Decoder status | Recovered expected codeword |
|---|---|---|---|---|---|---|---|
| valid_enrolled | valid | 0 | True | False | True | no-errors | True |
| valid_fresh_within_radius | valid | 8 | True | False | True | corrected | True |
| invalid_outside_radius | invalid | 9 | True | False | True | chien-roots-0-locator-degree-8 | False |
| invalid_codeword | invalid | 0 | False | False | True | corrected | False |
| invalid_wrong_device_secret | invalid | 0 | True | False | False | no-errors | True |
| invalid_corrupted_helper_data | invalid | 1 | True | True | True | corrected | True |
| invalid_modified_nonce | invalid | 0 | True | False | True | no-errors | True |
| invalid_modified_session | invalid | 0 | True | False | True | no-errors | True |
| invalid_modified_resource | invalid | 0 | True | False | True | no-errors | True |
| invalid_modified_transcript | invalid | 0 | True | False | True | no-errors | True |

All vectors are deterministic synthetic data generated by `src/qpriv_zta/experiments/e7_vectors.py` from seed `20261204`. They are not biometric samples, device secrets or production traffic. Private witness JSON is retained only under the ignored `artifacts/e7/private/` tree and is never written to the CSV, manifest or this report.

## 8. Negative tests and acceptance criteria

| Case | Operation | Expected | Observed | Failure stage | Result |
|---|---|---|---|---|---|
| invalid_outside_radius | Invalid witness rejection | reject at witness generation | witness_generation | witness_generation | PASS |
| invalid_codeword | Invalid witness rejection | reject at witness generation | witness_generation | witness_generation | PASS |
| invalid_wrong_device_secret | Invalid witness rejection | reject at witness generation | witness_generation | witness_generation | PASS |
| invalid_corrupted_helper_data | Invalid witness rejection | reject at witness generation | witness_generation | witness_generation | PASS |
| invalid_modified_nonce | Invalid witness rejection | reject at witness generation | witness_generation | witness_generation | PASS |
| invalid_modified_session | Invalid witness rejection | reject at witness generation | witness_generation | witness_generation | PASS |
| invalid_modified_resource | Invalid witness rejection | reject at witness generation | witness_generation | witness_generation | PASS |
| invalid_modified_transcript | Invalid witness rejection | reject at witness generation | witness_generation | witness_generation | PASS |
| valid_enrolled_control | Verification control | accept | accept | — | PASS |
| tampered_public_commitment | Tampered public input | reject | reject | — | PASS |
| tampered_public_helper_hash | Tampered public input | reject | reject | — | PASS |
| tampered_public_nonce | Tampered public input | reject | reject | — | PASS |
| tampered_public_session_id | Tampered public input | reject | reject | — | PASS |
| tampered_public_resource_id | Tampered public input | reject | reject | — | PASS |
| tampered_public_transcript_hi | Tampered public input | reject | reject | — | PASS |
| tampered_public_transcript_lo | Tampered public input | reject | reject | — | PASS |
| tampered_public_protocol_tag | Tampered public input | reject | reject | — | PASS |
| tampered_public_context_tag | Tampered public input | reject | reject | — | PASS |
| tampered_proof_point | Tampered proof point | reject | reject | — | PASS |
| wrong_setup_vk | Wrong setup | reject | reject | — | PASS |

| Acceptance criterion | Result | Evidence |
|---|---|---|
| Circuit compiles and the R1CS is recorded | PASS | constraints=4235, wires=4189, public=9, private=191 |
| All valid vectors produce verifying proofs | PASS | 2/2 valid vectors |
| Every tampered public input fails verification | PASS | 11 tampered-public/proof/wrong-setup cases; 0 accepted |
| Invalid witnesses fail with the stage recorded | PASS | 8 invalid-witness cases; stages=witness_generation |
| The circuit contains no BCH decoder | PASS | source scan for Berlekamp/Chien/syndrome/decode tokens |
| Groth16 classical and circuit-specific setup caveat documented | PASS | stated in this report and the manifest notes |
| Measured constraint count reported instead of the manuscript's 12,000 | PASS | measured constraints=4235 |
| Setup artifacts and hashes recorded | PASS | zkey=59fd795310ad8e65…, vk=57895e4eb3af0ebe… |

The `valid` column in the raw CSV records whether the cryptographic object (witness, proof or verification result) was valid; it is not a test-pass flag. For invalid vectors, `valid = False` is the expected outcome. The analysis derives pass/fail from the operation and the recorded failure stage.

## 9. Limitations and threats to validity

- **Synthetic vectors.** The 63-bit words, helper data and device-secret limbs are deterministic synthetic values. No CMU keystroke data, real biometric material or real device secret was used. E7 measures the proof system, not recognition accuracy.
- **No repository fidelity.** The repository contained no BCH, fuzzy extractor, commitment or protocol implementation. The frozen `[63,18,21]` code and Poseidon construction are E7 design choices, not reproductions of the manuscript's unspecified parameters.
- **Local trusted setup.** The powers-of-tau and phase-2 contributions were generated on one machine. This is not a production ceremony and does not provide the assurance of a multi-party ceremony.
- **Classical proof system.** Groth16 relies on pairing assumptions over BN254 and is not post-quantum secure. The surrounding protocol may use ML-KEM/ML-DSA, but the proof itself is classical.
- **Decoder outside the circuit.** The client runs the BCH decoder. The circuit proves that the supplied codeword is valid and within the error radius; it does not prove that the decoder was executed or that the client used the canonical decoding rule. Uniqueness within `t` follows from the code distance, but a malicious client can still choose any witness satisfying the relation.
- **No liveness or client honesty.** A replayed genuine behavioural sample, a compromised capture path or a compromised client can produce a valid proof. The proof is not a liveness attestation.
- **Compromised client.** A client that retains `c` and `s` can generate proofs for any fresh context without a new behavioural sample. This is the device-secret boundary explored in E10, not a property E7 can remove.
- **Verifier must pin enrolment and context values.** The proof binds the public `commitment`, `helper_hash`, `protocol_tag`, nonce, session, resource and transcript to the context tag, but it does not establish which account those values belong to or that they match the verifier's current challenge. The verifier must obtain the enrolled commitment and helper hash from an authenticated directory, check `protocol_tag`, and compare the nonce, session, resource and transcript values with its own state; otherwise a substituted tuple or a proof for another context could be accepted.
- **Wrong-setup control is not an independent ceremony.** The negative control uses a second contribution from the same initial zkey, so it tests key separation but not a fully independent ceremony.
- **Timing scope.** Timings exclude Node process startup and include snarkjs file I/O. They are not end-to-end network or protocol latencies. Peak RSS is a batch-level process peak, not per-iteration memory. The host is a laptop-class CPU without frequency pinning; the proof-time spread reflects thermal/frequency variation and background load, so the report gives medians and P95 rather than a best-case number.

## 10. Reproducibility

```powershell
# 1. Compile the circuit and run the local setup + benchmarks
.venv\Scripts\python.exe scripts\run_e7.py

# 2. Reuse an existing setup (skip phase-2 setup)
.venv\Scripts\python.exe scripts\run_e7.py --skip-setup

# 3. Quick smoke run
.venv\Scripts\python.exe scripts\run_e7.py --quick

# 4. Regenerate only the report from the retained CSV
.venv\Scripts\python.exe scripts\summarize_e7.py
```

The raw measurements are in `results/raw/E7_zkp.csv`; the processed summary is in `results/processed/E7_summary.csv`; the run manifest is in `results/raw/manifests/E7_run_E7-20261204T184429Z-c63582.json`. Public proof evidence is in `results/raw/E7_proofs/`, and the frozen statement is in `docs/zkp_statement.md`.

