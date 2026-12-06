# E11 Final Report - Key Substitution Experiment

## Status

E11 P0-P5 are complete. P6 has not started. E12 and E13 have not been started.

This report combines the environment and cryptographic foundations (P0/P1), the
protected protocol design (P2), the functional attack outcomes (P3), the
naive-versus-protected comparison (P4) and the repeated-trial evaluation (P5).
It distinguishes functional test outcomes, repeated-trial observations,
security properties supported by the protocol design, and claims that remain
unproven.

## 1. Scope and research question

E11 studies key substitution in a post-quantum authenticated key-establishment
handshake. The research question is:

> Does signing the ML-KEM public key and its surrounding metadata, then
> validating the signed package against a locally pinned ML-DSA trust anchor
> before encapsulation, prevent the tested key-substitution, metadata-tampering,
> replay, freshness and context-binding attacks?

E11 is an isolated key-establishment experiment. It is **not** the complete
QPriv-ZTA framework. Behavioural biometrics, fuzzy extraction, zero-knowledge
proofs, the ZTA policy engine, E12 and E13 are out of scope.

## 2. Environment and cryptographic foundations (P0/P1)

Recorded environment:

- Python 3.14.7 on Windows.
- `cryptography` 49.0.0, OpenSSL 4.0.1, pytest 9.2.0.
- ML-KEM-768 (FIPS 203) for key encapsulation.
- ML-DSA-65 (FIPS 204) for signatures.
- SHA-256 transcripts and HKDF-SHA256 domain-separated key derivation.
- HMAC-SHA256 key-confirmation tags checked in constant time.

The implementation uses the standard FIPS 203/204 primitives shipped in
`cryptography`. It does not implement cryptography from scratch and does not use
`liboqs`.

P1 provides canonical, domain-tagged, unambiguous serialization. The canonical
encoding is tested for round-trips, malformed inputs, encoding ambiguity and
domain separation. All keys in the repository are test-only. The trust-store
configuration contains public keys only; private seeds are never written to
configuration files or logs. Private key objects redact themselves in `repr()`.

ML-KEM-512 is not exposed by the installed backend. It is used only as an
unsupported suite identifier in policy tests. ML-KEM-1024 is library-supported
but forbidden by the fixed E11 policy; it is also used only as an identifier in
policy tests. E11 makes no ML-KEM-512 or ML-KEM-1024 cryptographic benchmark
claim.

## 3. Protected protocol design (P2)

The protected protocol is a four-message handshake:

1. **ClientHello:** fresh session id, fresh client nonce, expected server
   identity, offered suite/version, requested resource.
2. **Server key package:** the server generates a fresh ephemeral ML-KEM-768 key
   pair and signs a canonical package containing the server identity, signing
   key id, session id, client nonce, resource, protocol version, KEM/signature
   algorithms, ML-KEM public key, KEM key id, validity window and epoch.
3. **Client ciphertext:** the client looks up the pinned ML-DSA key for the
   expected server identity, verifies the signature and every package field,
   and only then encapsulates to the ML-KEM public key. Encapsulation is
   counted, so a rejected package must leave the counter at zero. The client
   sends the ML-KEM ciphertext and its confirmation tag.
4. **ServerFinished:** the server marks the session consumed before checking the
   client confirmation, decapsulates, derives the same transcript-bound keys,
   verifies the client tag in constant time, and returns its own confirmation
   tag. The client verifies the server tag before accepting the session.

The transcript hash covers the exact canonical ClientHello, signed key package
and ML-KEM ciphertext. HKDF-SHA256 derives four domain-separated keys. Both
confirmation tags are HMACs checked in constant time, and success requires both.
Pending state is cleared on success, rejection, timeout and exception. The
server's pending-session state is single-use. The injectable clock makes expiry
and freshness behaviour deterministic in tests.

## 4. P3 functional attack outcomes

P3 treats the attacker as an in-process transformer of canonical handshake
bytes. It covers T1-T10 and supplementary integrity tests S1-S5. The protected
reference:

- accepted the legitimate T1 handshake;
- rejected every tested substitution, tampering, replay, freshness and
  context-binding attack at the expected check;
- never encapsulated on a rejected package;
- kept the encapsulation counter at zero for rejected client-side packages;
- cleared pending state on rejection;
- rejected tampered ciphertexts and confirmation tags;
- rejected replayed server confirmations and consumed-session reuse.

P3 reported **15/15 scenarios passed**. These are functional outcomes in the
in-process harness, not statistical or real-world claims.

## 5. P4 naive-versus-protected comparison

P4 reuses the P3 transformations and runs each attack twice: once against the
unchanged protected reference and once against an isolated naive control with
only the named protection disabled. The controls cover:

- missing KEM public-key authentication and key-ID binding (N1);
- network-supplied ML-DSA verification-key trust (N2);
- missing server identity binding (N3);
- suite and protocol-version policy bypass (N4);
- incomplete signed-metadata validation (N5);
- missing client/server freshness and consumed-state checks (N6);
- missing resource/session binding (N7);
- a fully weakened aggregate configuration (N8).

P4 reported **23/23 scenarios passed**. The protected reference rejected every
attack at the expected check. The corresponding naive control accepted only
where its named protection was disabled. T3, T4, T5 and N8 additionally showed
real attacker ML-KEM decapsulation and matching derived keys, recorded only as
booleans.

P4 naive PASS means the deliberate weakness was exploited. It is not a security
success and does not show that the reference protocol is secure.

## 6. P5 repeated-trial evaluation

P5 repeats each of the 23 P4 scenarios 100 times with fresh session identifiers,
client nonces and ephemeral ML-KEM server key pairs. Each trial runs the same
logical attack against both configurations.

### 6.1 Execution

- 23 scenarios x 100 trials = **2,300 trials**.
- Protected and naive configurations in every trial.
- 2,300 distinct session-id hashes and 2,300 distinct nonce hashes.
- Independent protected and naive server state.
- Same P3/P4 attack transformations.
- No private keys, seeds, shared secrets, session keys or confirmation tags
  written to the evidence.

### 6.2 Observed outcomes

| Configuration | Trials | Accepted | Rejected | Acceptance frequency | Wilson 95% (acceptance) |
|---|---|---|---|---|---|
| Protected | 2300 | 0 | 2300 | 0.0 | [0.0, 0.001667] |
| Naive | 2300 | 2299 | 1 | 0.999565 | [0.997541, 0.999923] |

The protected reference rejected all 2,300 attacks at the expected checks with
zero attack encapsulation. Its rejection reasons were distributed across
`signature_invalid` (500), `identity_mismatch` (200), `suite_not_allowed` (300),
`protocol_version_mismatch` (200), `key_id_mismatch` (100), `expired` (200),
`epoch_not_allowed` (100), `resource_mismatch` (200), `session_mismatch` (200),
`session_consumed` (100), `session_expired` (100) and `no_pending_session`
(100).

The naive controls accepted 2,299 of 2,300 trials. The single rejection was
T2-0087: the byte flip produced an invalid ML-KEM public-key encoding, which the
naive control still rejected with `kem_key_invalid` because the T2 control
leaves the KEM encoding check enabled. The trial is preserved as an unexpected
naive outcome; the pre-registered expected outcome was not changed. The 99
accepted T2 trials still demonstrate the signature/key-ID binding failure.

T2 naive acceptance was 99/100 = 0.99, Wilson 95% CI [0.945514, 0.998233].
All other scenarios accepted 100/100 naive trials.

### 6.3 Attacker decapsulation

T3, T4, T5 and N8 each produced:

- 100/100 attacker decapsulation successes;
- 100/100 matching attacker/client derived-key booleans;
- 100/100 authenticated attacker sessions.

Across P5, the naive configuration had 400 attacker decapsulation successes and
400 authenticated attacker sessions; the protected configuration had 0. T2 is
excluded because no private key exists for an arbitrary flipped public key.
T6 and the T8 metadata cases do not involve an attacker KEM key.

### 6.4 Replay, freshness and cleanup

- T9c protected: first use accepted, exact replay rejected `session_consumed`
  in 100/100 trials; naive accepted both uses in 100/100 trials.
- T9d protected: post-expiry ciphertext rejected `session_expired` in 100/100
  trials; naive accepted it in 100/100 trials.
- T9e protected: first package accepted, second package rejected
  `no_pending_session` in 100/100 trials with zero second encapsulation; naive
  accepted and re-encapsulated in 100/100 trials.
- Session cleanup failures: 0 protected, 0 naive.

## 7. What the evidence supports

Within the implemented in-process harness and threat model, the evidence
supports the following design properties:

1. **Signed KEM-key binding:** the protected client rejects a modified ML-KEM
   public key when the original signature is retained.
2. **Pinned trust anchor:** the protected client rejects a package signed by an
   attacker key even when the attacker supplies its own verification key over
   the same channel.
3. **Server identity binding:** the protected client rejects a validly signed
   package that claims a different server identity.
4. **Suite and version policy:** the protected client rejects unsupported suite
   identifiers and protocol-version downgrades before encapsulation.
5. **Signed metadata binding:** the protected client rejects tampering with the
   KEM key id, server id, protocol version, validity window, epoch and resource.
6. **Freshness:** the protected client rejects expired packages, including when
   only the injectable clock is advanced.
7. **Session and resource binding:** the protected client rejects packages from
   another session or another requested resource.
8. **Single-use state:** the protected server rejects exact ciphertext replay
   and post-expiry pending-session use; the protected client rejects a second
   package in the same session.
9. **Key confirmation:** the protected server and client verify confirmation
   tags in constant time before accepting a session.
10. **Fail-closed encapsulation accounting:** protected client-side rejections
    leave the encapsulation counter at zero.

The naive controls make the attacks meaningful: each named protection, when
removed in isolation, produced the predicted exploitation outcome in the
repeated trials, with the one documented T2 encoding exception.

## 8. What remains unproven

E11 does **not** establish:

- a real-world probability that any attack succeeds;
- security against side-channel, fault, implementation or supply-chain attacks;
- security of a live network, TLS, browser or operating-system deployment;
- security of an independent protocol implementation;
- security of ML-KEM-512 or ML-KEM-1024 in this experiment;
- authentication latency, throughput, energy, memory or scalability;
- behavioural-biometric security, fuzzy-extraction security or ZKP security;
- security of the complete QPriv-ZTA framework.

The P5 confidence intervals describe only the observed frequency in this
harness. The 100 trials per scenario are repeated software executions, not 100
independent production systems or human subjects. No broad statistical
significance or real-world generalization is claimed.

## 9. Reproducibility

```powershell
cd D:\EXP
python experiments\E11_key_substitution\run_p5.py
python experiments\E11_key_substitution\run_p5.py --from-raw
python -m pytest experiments\E11_key_substitution\test_p5.py
python -m pytest tests experiments\E11_key_substitution\test_p4.py experiments\E11_key_substitution\test_p5.py
```

Test results:

- P0-P3 baseline: **183 passed**.
- P4 functional tests: **14 passed**.
- P5 functional and consistency tests: **20 passed**.
- Integrated suite: **217 passed**, 1 unrelated `anyio` deprecation warning.

Artifacts:

- `P2_Report.md`, `P2_evidence.json`, `P2_test_output.txt`
- `P3_Report.md`, `P3_evidence.json`, `P3_test_output.txt`
- `P4_Report.md`, `P4_evidence.json`, `P4_test_output.txt`
- `P5_Report.md`, `P5_evidence.json`, `P5_test_output.txt`
- `results/raw/P5_trials.jsonl` (2,300 lines, SHA-256
  `f0abe62670253c1999d8e5e961398999500fdb4060982e01a0d6856cc0e71e31`)
- `environment.json` (refreshed at P5)

The P5 evidence contains 21 source hashes and 23 configuration hashes. The raw
trial file contains public outcome metadata only. The total P5 harness execution
duration (7.743764 s) is recorded for reproducibility only and is not a
cryptographic performance result.

## 10. Limitations and deviations

1. The naive control is a subclass of the reference client/server, not an
   independent protocol implementation. It must not be used for deployment.
2. The reference `KeyPackage` carries a signing-key identifier, not a full
   embedded ML-DSA verification key. N2 models the naive trust assumption as a
   caller-supplied network verification key.
3. ML-KEM-512 is not exposed by the installed backend; T7a/T8b use it only as
   an identifier. ML-KEM-1024 is policy-forbidden; T7b uses only the identifier.
4. T2 has no private key for the flipped key, so attacker decapsulation is not
   claimed. T3 provides the real attacker-key decapsulation evidence.
5. T6 and the T8 metadata cases do not involve an attacker KEM key; their
   failure is acceptance of wrong identity/metadata.
6. T9c/T9d use independent protected and naive servers because ML-DSA
   signatures are randomized. Each server receives the ciphertext produced
   against it and applies the same replay/expiry transformation.
7. T9a and T10b intentionally exercise the same cross-session transformation
   under separate required test IDs.
8. N8 disables every named protection; it demonstrates aggregate client-side
   risk only.
9. The T2 encoding exception is a real observed outcome of the pre-registered
   byte-flip transformation. It is preserved and reported; the expected outcome
   was not changed.
10. No E11 result validates behavioural biometrics, fuzzy extraction, ZKP
    security or the complete QPriv-ZTA framework.

## 11. Phase status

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

E11 stops at P5 for review. E12 and E13 have not been started.
