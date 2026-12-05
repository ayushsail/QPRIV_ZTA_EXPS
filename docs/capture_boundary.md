# E9 capture boundary and assurance scope

## 1. Boundary definition

E9 injects input at the **in-process event boundary** of a test client. An
attempt is a sequence of 32 key-down/key-up events:

```text
key_00 down -> key_00 up -> key_01 down -> key_01 up -> ... -> key_31 up
```

The experiment constructs these timestamps directly. The test client then:

1. validates event ordering, finiteness, positive dwell and total duration;
2. extracts 32 dwell intervals and 31 inter-key flight intervals (63 features);
3. validates the feature vector against the frozen dwell/flight limits;
4. passes the vector to the behavioural matcher, quantizer, BCH fuzzy
   extractor and E7 proof pipeline.

This boundary is below the behavioural feature extractor but above any real
operating-system input source. It is the earliest point at which the E9 plan's
injection classes can be expressed without modifying a production input stack.

## 2. What is real and what is test-only

Real components:

- E7 BCH(63,18,21) code-offset helper generation and bounded-distance decoding;
- E7 Poseidon commitment, helper hash and context-tag construction;
- E7 Groth16 circuit, witness generator, proving key and verification key;
- snarkjs witness/prove/verify operations, executed for every attempt that
  reaches the proof stage.

Test-only components introduced for E9 (the repository had none):

- synthetic population and target-account generator;
- raw-event constructor and timing feature extractor;
- behavioural distance matcher and per-target threshold calibration;
- quantizer and client-side fuzzy reconstruction orchestration;
- policy decision that checks the enrolled commitment/helper hash and the
  fresh challenge context.

These are research-harness components. They are not a production
authenticator, have no secure key storage, and do not implement a real user
enrolment ceremony.

## 3. What is not evaluated

E9 does **not** evaluate:

- OS-level input hooks, kernel drivers, secure input paths or accessibility
  APIs;
- hardware attestation, TPM/TEE-backed capture, or platform integrity;
- a real biometric or behavioural dataset;
- a production deployment, key-management service or multi-tenant policy;
- human liveness detection of any kind.

No trusted-capture flag is enabled. `trusted_capture_enabled` is `false` in the
configuration and in every result row. A successful attack therefore must not
be described as a bypass of a trusted capture path, because no such path exists
here.

## 4. Data separation

Deterministic RNG streams are derived from the master seed with distinct
purpose labels:

| Stream | Used for | Visible to attacker |
|---|---|---|
| `population` | auxiliary population mean/covariance | class B |
| `target-latent` | synthetic target profiles | no |
| `enrollment` | enrolment mean and template bits | no |
| `validation` | per-target behavioural threshold | no |
| `victim-leak` | class C mean/std estimate (10 samples) | class C |
| `replay-capture` | class D captured genuine event pool | class D |
| `features` / `challenge` | held-out test attempts and fresh challenges | no |

The authentication threshold is computed only from each target's validation
split. Held-out test samples are never used to fit the attacker, select feature
limits, or tune the threshold. Class C uses only the declared leak stream, not
enrolment, validation or test samples. Class D uses only the capture stream.

## 5. Proof freshness versus input origin

The frozen E7 circuit binds:

```text
commitment, helper_hash, nonce, session_id, resource_id,
transcript_hi, transcript_lo, protocol_tag, context_tag
```

It proves that the private BCH/codeword/secret witness satisfies the committed
relation and that the context tag matches those public values. The server
verifies the proof against the E7 verification key and checks the enrolled
commitment and helper hash.

This gives **proof validity and proof freshness**, not **input provenance** or
**human presence**:

- a fresh nonce prevents an old proof from being reused under a new challenge;
- it does not prevent a new proof from being generated over synthetic or
  replayed timing input;
- the epoch is envelope-level metadata, not a circuit-bound value, so it
  cannot establish that the input was captured in the current session;
- there is no attestation binding the timing vector to a trusted capture
  device or a live user.

E9 therefore reports class C and class D acceptance as residual
behavioural/liveness risk. It does not attribute prevention to cryptography,
and it does not claim that Groth16 or Poseidon is broken. The cryptographic
proofs in accepted cases are sound and fresh; the assurance gap is upstream of
the proof statement.

## 6. Reproducing the proof stages

The E7 proving artifacts are local build products and are gitignored:

```text
artifacts/e7/build/qpriv_auth_js/qpriv_auth.wasm
artifacts/e7/setup/qpriv_auth_final.zkey
artifacts/e7/setup/verification_key.json
```

A fresh clone must complete the E7 build/setup before running E9's proof
stages. E9 fails early with a clear message if an artifact is missing; it never
silently substitutes a mock proof. Witness inputs, witnesses and proofs are
written only to a per-attempt temporary directory and deleted after the
attempt. The results tree retains aggregate stage outcomes, scores, seeds and
details, never raw timing traces, witnesses, device secrets, codewords or
helper arrays.

## 7. Relationship to E6–E8

E9 is a separate experiment:

- it does not reuse E8 replay packets or expected outcomes;
- it does not modify the E7 circuit, verification key or public-signal order;
- it introduces its own test-only behavioural pipeline and synthetic accounts;
- it records its own run ID, manifest, raw CSV, summary, figure and report.

The only shared components are the frozen E7 cryptographic primitives and the
E7 proving/verification artifacts, which are used as the real proof backend.
