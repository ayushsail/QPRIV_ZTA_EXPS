# P5 Report - Repeated-Trial Evaluation and Final Results

## 1. Scope

P5 repeats the 23 P4 key-substitution scenarios 100 times each against two
configurations:

- **A. Protected reference:** the unchanged client/server in `src/qpriv_zta/`.
- **B. Naive control:** the corresponding `NaiveControlClient` /
  `NaiveControlServer` configuration with only the named protection disabled.

This is a repeated software protocol evaluation. It measures the consistency of
the functional P3/P4 outcomes in this in-process harness. It is **not** a
real-world estimate of the probability that an attack succeeds against an
arbitrary deployment, and the 100 trials per scenario are not 100 independent
production systems or human subjects.

No P5 work started E12 or E13. No end-to-end latency, throughput, energy,
memory or scalability benchmark was performed.

## 2. Pre-registered design

The scenario set, attack transformations, negative-control weaknesses and
expected outcomes were defined before the P5 results were observed:

- 23 scenarios: T2-T10e, T10a/T10b and N8.
- 100 trials per scenario.
- 2,300 total trials.
- Both protected and naive configurations in every trial.
- The same logical attack transformation for both configurations.
- The same P3/P4 byte-level transformations; P5 does not define a second
  attack semantics.

A naive PASS means the deliberately disabled protection was exploited. It is
not a security success and does not show that the reference protocol is secure.

## 3. Freshness and randomness

Every trial uses:

- a fresh 32-byte session identifier;
- a fresh 32-byte client nonce;
- a fresh 64-byte FIPS 203 seed for each server-side ephemeral ML-KEM-768 key
  pair;
- fresh attacker ML-KEM and ML-DSA key pairs where the scenario requires an
  attacker key;
- independent protected and naive server session state;
- the approved `cryptography`/OpenSSL randomness source.

The fixed public test identities and pinned trust anchors are unchanged. No
private key, seed, shared secret, derived session key or confirmation tag is
written to the raw or aggregate evidence. Session and nonce identifiers are
recorded only as SHA-256 hashes; the raw file contains 2,300 distinct session
hashes and 2,300 distinct nonce hashes.

## 4. Measurements and classification

Each trial records public outcome metadata for both configurations:

`trial_id`, `scenario_id`, `configuration_id`, `attack_name`, `client_accept`,
`server_accept`, `signature_verification_result`, `policy_validation_result`,
`encapsulation_invocation_count`, `attacker_decapsulation_success`,
`attacker_shared_secret_match_boolean`, `authenticated_session_established`,
`key_confirmation_result`, `replay_accepted`, `cleanup_success`,
`rejection_reason`, `expected_outcome`, `actual_outcome` and `status`.

Classification rules:

- **T2:** acceptance and encapsulation show a key-integrity/signature-binding
  failure. There is no private key for an arbitrary flipped public key, so
  attacker decapsulation is **not claimed** and is recorded as `null`.
- **T3:** real attacker ML-KEM-768 decapsulation, shared-secret equality and
  attacker session establishment are required for exploitation.
- **T4/T5:** the naive client must accept the attacker-controlled
  verification-key/signature combination. Pinned trust-anchor failure is kept
  distinct from ordinary signature parsing failure.
- **T6:** the measured failure is acceptance of a server identity different
  from the expected identity. No attacker KEM key is involved.
- **T7:** ML-KEM-512 and ML-KEM-1024 are suite-identifier/policy cases only. No
  ML-KEM-512 or ML-KEM-1024 cryptographic operation is claimed.
- **T8:** each tampered metadata field is reported separately.
- **T9c:** first-use acceptance and subsequent replay acceptance are recorded
  separately.
- **T9d:** the injectable clock is advanced past the server pending-session
  expiry.
- **T9e:** first-package acceptance, second-package acceptance and the second
  encapsulation count are recorded separately.
- **T10:** cross-resource and cross-session acceptance are recorded separately.
- **N8:** the fully weakened aggregate control disables every named protection.

## 5. Results

All counts below are derived from
`results/raw/P5_trials.jsonl`. The preserved raw file contains 2,300 trials.

| Scenario | Protected | Naive | Naive attacker decapsulation | Unexpected (P/N) | Status |
|---|---|---|---|---|---|
| T2 | 0/100 accepted; signature_invalid=100 | 99/100 accepted; kem_key_invalid=1 | 0 | 0/1 | FAIL (documented) |
| T3 | 0/100 accepted; signature_invalid=100 | 100/100 accepted | 100 | 0/0 | PASS |
| T4 | 0/100 accepted; signature_invalid=100 | 100/100 accepted | 100 | 0/0 | PASS |
| T5 | 0/100 accepted; signature_invalid=100 | 100/100 accepted | 100 | 0/0 | PASS |
| T6 | 0/100 accepted; identity_mismatch=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T7a | 0/100 accepted; suite_not_allowed=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T7b | 0/100 accepted; suite_not_allowed=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T7c | 0/100 accepted; protocol_version_mismatch=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T8a | 0/100 accepted; key_id_mismatch=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T8b | 0/100 accepted; suite_not_allowed=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T8c | 0/100 accepted; identity_mismatch=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T8d | 0/100 accepted; protocol_version_mismatch=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T8e | 0/100 accepted; expired=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T8f | 0/100 accepted; epoch_not_allowed=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T8g | 0/100 accepted; resource_mismatch=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T9a | 0/100 accepted; session_mismatch=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T9b | 0/100 accepted; expired=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T9c | 0/100 accepted; session_consumed=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T9d | 0/100 accepted; session_expired=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T9e | 0/100 accepted; no_pending_session=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T10a | 0/100 accepted; resource_mismatch=100 | 100/100 accepted | 0 | 0/0 | PASS |
| T10b | 0/100 accepted; session_mismatch=100 | 100/100 accepted | 0 | 0/0 | PASS |
| N8 | 0/100 accepted; signature_invalid=100 | 100/100 accepted | 100 | 0/0 | PASS |

The T2 row is marked FAIL because one of the 100 naive trials did not produce
the pre-registered naive outcome. The cause and the preserved evidence are
described in section 6. The protected column is correct in every row: the
reference rejected every attack at the expected check with zero attack
encapsulation.

## 6. The T2 encoding exception

Trial `T2-0087` is the only unexpected trial in the recorded run:

- Protected: rejected `signature_invalid`, zero encapsulation.
- Naive: rejected `kem_key_invalid`, zero encapsulation.

Cause: the T2 transformation flips one byte of the 1,184-byte ML-KEM-768 public
key and retains the original signature. In one of 100 trials the flipped value
failed the library's ML-KEM public-key validation. The T2 naive control
deliberately disables only `SIGNATURE` and `KEM_KEY_ID`; it does **not** disable
`KEM_KEY_ENCODING`, so the encoding check remained active and rejected the
package before encapsulation.

This is not a protected-reference success. It is a payload-dependent property
of the byte-flip attack: a corrupted key encoding can be rejected even by the
naive control. The 99 accepted trials still demonstrate the signature/key-ID
binding failure. The pre-registered expected naive outcome remains "accepted";
the trial is marked `FAIL` and is preserved in the raw evidence. The expected
outcome and the attack transformation were not changed after observing the
result.

T2 naive acceptance: 99/100 = 0.99, Wilson 95% CI [0.945514, 0.998233].
T2 protected rejection: 100/100 `signature_invalid`, Wilson 95% CI for
acceptance [0.0, 0.036993].

## 7. Aggregate statistics

| Configuration | Trials | Accepted | Rejected | Acceptance frequency | Wilson 95% (acceptance) | Rejection frequency | Wilson 95% (rejection) |
|---|---|---|---|---|---|---|---|
| Protected | 2300 | 0 | 2300 | 0.0 | [0.0, 0.001667] | 1.0 | [0.998333, 1.0] |
| Naive | 2300 | 2299 | 1 | 0.999565 | [0.997541, 0.999923] | 0.000435 | [0.000077, 0.002459] |

Protected rejection-reason distribution:

| Reason | Count |
|---|---|
| signature_invalid | 500 |
| identity_mismatch | 200 |
| suite_not_allowed | 300 |
| protocol_version_mismatch | 200 |
| key_id_mismatch | 100 |
| expired | 200 |
| epoch_not_allowed | 100 |
| resource_mismatch | 200 |
| session_mismatch | 200 |
| session_consumed | 100 |
| session_expired | 100 |
| no_pending_session | 100 |

Naive rejection-reason distribution: `kem_key_invalid = 1`.

Attacker decapsulation and session statistics:

| Configuration | Decapsulation success | Shared-secret match | Authenticated attacker session |
|---|---|---|---|
| Protected | 0 | 0 | 0 |
| Naive | 400 | 400 | 400 |

The 400 naive successes are exactly 100 each for T3, T4, T5 and N8. T2 is not
included because no private key exists for the flipped public key.

Session cleanup: 0 failures in 2,300 protected trials and 0 failures in 2,300
naive trials.

### Encapsulation-count interpretation

- For client-side package scenarios, the count is the attack-relevant
  encapsulation count. A protected rejection has count 0; a naive acceptance
  has count 1.
- For T9c/T9d, the count is the legitimate setup client's encapsulation (1).
  The attack is the server's acceptance of the replayed or expired ciphertext,
  measured by `server_accept` and `replay_accepted`, not by a new client
  encapsulation.
- For T9e, the count is the second-package encapsulation: 0 for the protected
  client and 1 for the naive client.

The protected aggregate therefore contains 200 setup encapsulations from T9c
and T9d, not 200 accepted attacks.

## 8. Replay, freshness and context binding

- **T9c:** protected first use accepted, exact replay rejected
  `session_consumed` in 100/100 trials; naive accepted both uses in 100/100
  trials.
- **T9d:** protected rejected the post-expiry ciphertext `session_expired` in
  100/100 trials; naive accepted it in 100/100 trials.
- **T9e:** protected accepted the first package and rejected the second
  `no_pending_session` in 100/100 trials with zero second encapsulation; naive
  accepted the second package and re-encapsulated in 100/100 trials.
- **T9a/T10b:** protected rejected the cross-session package
  `session_mismatch` in 100/100 trials; naive accepted it in 100/100 trials.
- **T10a:** protected rejected the cross-resource package `resource_mismatch`
  in 100/100 trials; naive accepted it in 100/100 trials.

## 9. Statistical interpretation and limits

The Wilson intervals describe only the observed frequency in this harness. They
do not establish a real-world attack probability, a security level, or a
generalization to other implementations, networks, key lifetimes or threat
models. The 100 trials per scenario are repeated software executions, not 100
independent human subjects or production systems.

The protected configuration's observed upper bound of 0.001667 (0.1667%) for
attack acceptance is a property of this 2,300-trial sample, not a proof that
the reference protocol can never be attacked. The naive configuration's
observed acceptance is dominated by the deliberately disabled protections and
is not a statement about the reference protocol.

No broad statistical significance claim is made. The one T2 exception is
reported explicitly and is not averaged away.

## 10. Reproducibility

Commands:

```powershell
cd D:\EXP
python experiments\E11_key_substitution\run_p5.py
python experiments\E11_key_substitution\run_p5.py --from-raw
python -m pytest experiments\E11_key_substitution\test_p5.py
python -m pytest tests experiments\E11_key_substitution\test_p4.py experiments\E11_key_substitution\test_p5.py
```

Results:

- P5 functional and consistency tests: **20 passed**.
- Integrated suite: **217 passed** (183 P0-P3 + 14 P4 + 20 P5), 1 unrelated
  `anyio` deprecation warning.
- Raw trial evidence: `results/raw/P5_trials.jsonl`, 2,300 lines, SHA-256
  `f0abe62670253c1999d8e5e961398999500fdb4060982e01a0d6856cc0e71e31`.
- Aggregate evidence: `P5_evidence.json`, with 21 source hashes and 23
  configuration hashes.
- Environment: Python 3.14.7, `cryptography` 49.0.0, OpenSSL 4.0.1,
  pytest 9.2.0.
- Total P5 harness execution duration: 7.743764 s. This is recorded for
  reproducibility only and is **not** a cryptographic performance result.

Reproducibility is supported by source hashes, configuration hashes, software
and library versions, the scenario definitions, trial identifiers, exact
commands and public outcome metadata. Private keys, seeds, shared secrets,
derived session keys and confirmation tags are not stored to make trials
reproducible; the trials use fresh randomness.

## 11. Limitations and deviations

1. The naive control is a subclass of the reference client/server. It is not an
   independent protocol implementation and must not be used for deployment.
2. The reference `KeyPackage` carries a signing-key identifier, not a full
   embedded ML-DSA verification key. N2 models the naive trust assumption as a
   caller-supplied network verification key.
3. ML-KEM-512 is not exposed by the installed backend. T7a/T8b use it only as
   an identifier. ML-KEM-1024 is policy-forbidden; T7b uses only the
   identifier. No ML-KEM-512/1024 cryptographic operation is claimed.
4. T2 has no private key for the flipped key, so attacker decapsulation is not
   claimed. T3 provides the real attacker-key decapsulation evidence.
5. T6 and the T8 metadata cases do not involve an attacker KEM key; their
   failure is acceptance of wrong identity/metadata.
6. T9c/T9d use independent protected and naive servers because ML-DSA
   signatures are randomized. Each server receives the ciphertext produced
   against it and applies the same replay/expiry transformation; separate
   payload hashes are recorded.
7. T9a and T10b intentionally exercise the same cross-session transformation
   under separate required test IDs.
8. N8 disables every named protection; it demonstrates aggregate client-side
   risk only and is not a deployment model.
9. The T2 encoding exception is a real observed outcome of the pre-registered
   byte-flip transformation. It is preserved and reported; the expected outcome
   was not changed.
10. No P5 result validates behavioural biometrics, fuzzy extraction, ZKP
    security or the complete QPriv-ZTA framework.

## 12. Phase status

| Phase | Status |
|---|---|
| P0 | Complete |
| P1 | Complete |
| P2 | Complete |
| P3 | Complete |
| P4 | Complete |
| P5 | Complete (1 documented T2 encoding exception) |
| P6 | Not started |
| E12 | Pending |
| E13 | Pending |

P5 stops here for review. E12 and E13 have not been started.
