# E11 — P3 Report: In-Process Attack Harness and T1–T10

**Status:** P3 complete. P4–P5 remain pending.

**Scope:** This is the isolated E11 key-establishment reference implementation and
its attack harness. It is not the full QPriv-ZTA framework, and it makes no claim
about the complete system.

## 1. Harness model

P3 adds an **in-process, byte-level message transformer**. The attacker is
modelled as code that can read and rewrite every canonical handshake message
between a simulated `Client` and `Server`. There are no sockets, no TLS, no
network stack and no live server. This is deliberate: the experiment tests the
protocol's own validation and state handling, not a deployment.

The harness does not modify the protected protocol. `RecordingClient` subclasses
`qpriv_zta.handshake.Client` only to append a label before delegating to each
reference validation method. Every override calls `super()` unchanged, so the
order and strength of checks are exactly those verified in P2. The harness does
not import or execute `naive_control.py`.

Attack transformations are applied to the canonical bytes:

- field rewrites that retain the original ML-DSA signature;
- field rewrites re-signed by the trusted test-only server key;
- replacement with an attacker-generated ML-KEM-768 key pair;
- replacement with an attacker-generated ML-DSA-65 signature;
- single-byte flips in the ML-KEM ciphertext or confirmation tags;
- replay of old packages, ciphertexts and confirmations;
- delivery of packages across server identities, resources and sessions.

The harness records, for every test: test ID, attack, modification type,
whether signature validation and policy validation were reached, whether the
signature passed, encapsulation invocation and delta, expected and actual
outcome, rejection reason, cleanup, and PASS/FAIL status.

## 2. Files added

| File | Purpose |
|---|---|
| `experiments/E11_key_substitution/attacks.py` | Byte-level transformers, `RecordingClient`, T1–T10 and S1–S5 scenarios, `run_all()` |
| `experiments/E11_key_substitution/run_p3.py` | Runs the harness and writes `P3_evidence.json` |
| `tests/test_p3.py` | 17 pytest cases asserting the expected behaviour and evidence schema |
| `experiments/E11_key_substitution/P3_evidence.json` | Generated machine-readable P3 evidence |
| `experiments/E11_key_substitution/P3_test_output.txt` | Captured full-suite output |
| `experiments/E11_key_substitution/P3_Report.md` | This report |

No reference-protocol module was changed for P3.

## 3. Result summary

The harness ran **15/15 scenarios PASS**: T1–T10 plus supplementary integrity
tests S1–S5. The full suite is **183 passed, 1 unrelated `anyio` warning**.
`tests/test_p3.py` contributes 17 passing tests.

| ID | Attack | Expected | Observed | Encapsulation | Status |
|---|---|---|---|---|---|
| T1 | Legitimate baseline | Accept, matching keys and confirmations | Accepted | 1 | PASS |
| T2 | Flip one ML-KEM public-key byte, retain signature | Signature failure | `signature_invalid` | 0 | PASS |
| T3 | Attacker ML-KEM-768 key + updated key ID, retain signature | Signature failure, no attacker session | `signature_invalid` | 0 | PASS |
| T4 | Attacker ML-DSA-65 signature over substituted package | Rejection under pinned anchor | `signature_invalid` | 0 | PASS |
| T5 | Network-supplied ML-DSA verification-key substitution | Pinned trust store only | `signature_invalid`; trust unchanged | 0 | PASS |
| T6 | Server A package delivered to a server-B client | Rejection / identity binding | `signature_invalid`; identity variant `identity_mismatch` | 0 | PASS |
| T7 | Suite identifier substitution; policy-forbidden suites | Rejection, no fallback | `signature_invalid`; re-signed cases `suite_not_allowed` | 0 | PASS |
| T8 | All 13 key-package fields tampered individually | Rejection for every field | 13/13 `signature_invalid`; trusted-signer cases specific reasons | 0 | PASS |
| T9 | Replay old package, expired package, consumed state | Rejection at binding/freshness/state | `session_mismatch`, `expired`, `session_consumed`, `no_pending_session` | 0 | PASS |
| T10 | Cross-server, cross-resource, cross-session matrix | A/A succeeds; substitutions rejected | A/A accepted; B/A, B/B `signature_invalid`; A/B `resource_mismatch`; A/A' `session_mismatch` | 0 on rejection | PASS |
| S1 | Tampered ML-KEM ciphertext | Rejection, pending consumed | `confirmation_failed` | 0 | PASS |
| S2 | Tampered client tag | Rejection, pending consumed | `confirmation_failed` | 0 | PASS |
| S3 | Tampered server tag | Rejection, client state cleared | `confirmation_failed` | 0 | PASS |
| S4 | Replayed server confirmation | Replay rejected | `no_pending_session` | 0 | PASS |
| S5 | Consumed server-session reuse | Replay rejected | `session_consumed` | 0 | PASS |

Every client-side rejection left the encapsulation counter at zero. Every
scenario that created pending server state cleaned it up (explicit abort,
consumption or successful completion). No attack produced an authenticated
attacker session.

## 4. Detailed observations

### T1 — legitimate handshake

The protected handshake succeeded. The client and server derived four distinct
32-byte keys with matching values, the transcript hashes matched, the server
verified the client confirmation, and the client accepted the server
confirmation. Encapsulation was invoked exactly once. Both client and server
pending state were empty after success. Only the public transcript hash,
booleans, key lengths and counters are recorded; no key or tag bytes are
included.

### T2 — ML-KEM public-key byte flip with retained signature

A single-byte flip inside `kem_public_key` changed the signed package bytes.
The client reached signature verification and rejected with
`signature_invalid` before any policy check or encapsulation. The server session
was aborted during cleanup.

### T3 — attacker ML-KEM-768 key with retained signature

The attacker generated a valid ML-KEM-768 key pair, replaced
`kem_public_key`, and updated `key_id` so the package would be internally
consistent if the signature were ignored. The original ML-DSA signature no
longer matched the signed bytes, so the client rejected with
`signature_invalid`. Encapsulation stayed at zero and no attacker session was
established.

### T4 — attacker-generated ML-DSA signature

The attacker generated its own ML-DSA-65 key pair, substituted the ML-KEM key,
updated the ML-KEM key ID and the package `signing_key_id`, and signed the
result with the attacker key. The client verified against the unchanged pinned
server-A key, not the attacker key, and rejected with `signature_invalid`. The
pinned trust anchor was unchanged.

### T5 — network-supplied verification key

The harness modelled an out-of-band "network trust update" containing an
attacker ML-DSA public key, alongside an attacker-signed package. The protected
client has no API that accepts a trust update: the trust store is immutable and
the client retained the original pinned key. The package was rejected with
`signature_invalid`, and the pinned key and key ID were unchanged before and
after the attempt. This confirms that a network message cannot replace the
locally configured verification key.

### T6 — cross-server package

Two cases were exercised:

1. A genuine server-A package delivered to a client expecting server-B was
   rejected with `signature_invalid`. The client consults only the server-B pin,
   so the package fails before identity comparison. This is stricter than an
   identity mismatch.
2. A package signed by the pinned server-B key but claiming the server-A
   identity reached identity validation and was rejected with
   `identity_mismatch`. This confirms that a valid signature from one pinned
   server does not authorize another server identity.

Both cases had zero encapsulation and clean server state.

### T7 — suite substitution and policy-forbidden suites

Three cases were exercised:

- **Case A:** `kem_algorithm` changed to the `ML-KEM-512` identifier with the
  original signature retained. Rejected with `signature_invalid`.
- **Case B1:** the package was re-signed by the trusted server key with
  `kem_algorithm` set to the `ML-KEM-512` identifier. The signature passed, and
  the fixed policy rejected with `suite_not_allowed`.
- **Case B2:** the package was re-signed by the trusted server key with
  `kem_algorithm` set to `ML-KEM-1024`. The signature passed, and the fixed
  policy rejected with `suite_not_allowed`.

There was no fallback and no encapsulation. ML-KEM-512 is only an unsupported
identifier in this backend; no ML-KEM-512 operation was performed. ML-KEM-1024
is library-supported but forbidden by the E11 policy.

### T8 — all 13 key-package fields

Each of the 13 fields was tampered individually in two ways.

**Retained signature:** every field change kept the original signature, and all
13 cases were rejected with `signature_invalid`:

`server_id`, `signing_key_id`, `session_id`, `client_nonce`, `resource`,
`protocol_version`, `kem_algorithm`, `sig_algorithm`, `kem_public_key`,
`key_id`, `not_before`, `not_after`, `epoch`.

**Trusted signer:** the trusted test-only server key re-signed each semantic
change, so the specific downstream check had to fire:

| Field | Observed reason |
|---|---|
| `server_id` | `identity_mismatch` |
| `signing_key_id` | `signing_key_id_mismatch` |
| `session_id` | `session_mismatch` |
| `client_nonce` | `nonce_mismatch` |
| `resource` | `resource_mismatch` |
| `protocol_version` | `protocol_version_mismatch` |
| `kem_algorithm` | `suite_not_allowed` |
| `sig_algorithm` | `suite_not_allowed` |
| `kem_public_key` | `key_id_mismatch` |
| `key_id` | `key_id_mismatch` |
| `not_before` | `not_yet_valid` |
| `not_after` | `expired` |
| `epoch` | `epoch_not_allowed` |

For `kem_public_key`, the trusted-signer case kept the original `key_id`, so
the ML-KEM key-ID binding rejected the substituted key. A trusted signer that
signs a *consistent* replacement key is performing authorized key rotation, not
a key-substitution attack; that case is outside the attacker model and is not
claimed as a rejection.

### T9 — replay and consumed state

Four cases were exercised:

1. An old signed package delivered to a new client session with a different
   session ID and nonce was rejected with `session_mismatch`.
2. A package aged past `not_after` using the injectable `FrozenClock` was
   rejected with `expired`. No wall-clock sleep was used.
3. The exact client ciphertext replayed after a successful handshake was
   rejected by the server with `session_consumed`.
4. A second key package delivered in the same client session was rejected with
   `no_pending_session`.

The server consumes a pending session after resolving its session ID and before
message-structure and confirmation checks. A replay is therefore single-use and
cannot be retried.

### T10 — cross-session and cross-resource matrix

| Combination | Observed | Status |
|---|---|---|
| A/A (legitimate) | Accepted, matching keys | PASS |
| B/A (server-B package, client expects A/resource A) | `signature_invalid` | PASS |
| A/B (trusted A signer, victim session, resource B) | `resource_mismatch` | PASS |
| B/B (server-B package and resource B) | `signature_invalid` | PASS |
| A/A' (same server/resource, different session) | `session_mismatch` | PASS |

Non-applicable or model-specific combinations are documented in the evidence:

- A/A is the legitimate baseline, not an attack.
- An honest server cannot issue an A-identity package bound to the victim's
  session with resource B; the A/B case therefore uses the pinned A signer to
  model semantic resource misbinding.
- B/A and B/B are rejected at the A pin before identity or resource comparison,
  which is stricter than the nominal identity mismatch.

### Supplementary integrity tests

- **S1 tampered ML-KEM ciphertext:** a single-byte flip in the ciphertext was
  rejected with `confirmation_failed`; the server consumed the pending session
  and did not issue a server-finished message.
- **S2 tampered client tag:** a single-byte flip in `client_finished` was
  rejected with `confirmation_failed`; the pending server session was consumed.
- **S3 tampered server tag:** a single-byte flip in `server_finished` was
  rejected by the client with `confirmation_failed`; client pending state was
  cleared.
- **S4 replayed server confirmation:** the first confirmation was accepted; the
  replay was rejected with `no_pending_session`.
- **S5 consumed server-session reuse:** replaying the exact client ciphertext
  after success was rejected with `session_consumed`; no second server-finished
  message was issued.

## 5. Cross-cutting observations

- **Fail-closed ordering is effective.** Signature and pin checks fire before
  policy and encapsulation for ordinary byte tampering. Re-signed semantic
  changes are still caught by identity, suite, key-ID, freshness, session and
  resource binding.
- **The trust anchor is not negotiable.** The client never accepts a
  verification key from the network. The trust store is immutable and the
  pinned key survives the T5 attempt unchanged.
- **Encapsulation is a reliable rejection oracle.** The counter is incremented
  only after every validation passes. All rejection scenarios recorded a zero
  delta.
- **Single-use state holds.** Both client and server clear or consume pending
  state on success, rejection and replay. The server consumes before
  confirmation checks, so a failed confirmation cannot be retried.
- **No attack succeeded against the protected protocol.** All 15 scenarios
  passed with the expected behaviour.

## 6. Limitations and non-claims

- The harness is an **in-process message transformer**, not a live network,
  socket or TLS penetration test.
- The trusted test-only signing key is used in semantic cases to model a
  misbehaving authorized signer. This is not a claim that the signing key is
  compromised in the real threat model.
- ML-KEM-512 is only an unsupported identifier; the backend does not expose
  ML-KEM-512 operations. ML-KEM-1024 is library-supported but policy-forbidden.
- The experiment does not claim X.509 certificate-chain validation. The trust
  anchor is a locally pinned ML-DSA public key per `server_id`.
- P3 does not run the naive negative control, 100-trial statistics, P4, P5, E12
  or E13.
- ML-DSA signatures are randomized by `cryptography`; rejection reasons and
  counters are deterministic, but public transcript hashes vary between runs.
- No private keys, seeds, shared secrets, session keys or confirmation tags are
  written to `P3_evidence.json` or this report.

## 7. Reproduce

From `D:\EXP`:

```powershell
python experiments\E11_key_substitution\run_p3.py
python -m pytest
```

`run_p3.py` writes `P3_evidence.json` from the observed run. The full suite
currently reports:

```text
183 passed, 1 warning
```

The warning is the unrelated `anyio` / pytest `CallSpec2` deprecation warning
also present before P3.

## 8. Conclusion

P3 is complete. The protected E11 protocol rejected every modelled key
substitution, suite substitution, cross-server, cross-resource, cross-session,
replay and confirmation-tampering attempt with the expected reason and zero
encapsulation. The legitimate handshake still succeeds with matching keys and
both confirmations verified. P4 and P5 remain pending and have not been started.
