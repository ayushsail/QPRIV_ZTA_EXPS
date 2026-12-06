# P4 — Deliberately Insecure Negative Controls vs the Protected Reference

**Status:** P4 complete. P5, E12 and E13 have not been started.

## 1. Objective and scope

P4 demonstrates that the E11 attack harness can exploit deliberately weakened
protocol variants, while the unchanged protected reference rejects the same
attack transformations. It is a control-group experiment for the specific
security controls in the reference protocol, not a claim that the whole
QPriv-ZTA framework is secure.

The naive implementation is:

- an experimental negative control;
- **not** the original QPriv-ZTA implementation;
- **not** an implementation of any published protocol;
- **not** deployable;
- isolated under `experiments/E11_key_substitution/`;
- never imported or executed by `src/qpriv_zta/`.

The harness is in-process and byte-level. It is not a socket, TLS or live
network test. The protected reference implementation in `src/qpriv_zta/` was
not modified.

## 2. Existing scaffold and P4 changes

`naive_control.py` subclasses the reference `Client` and `Server`. Its default
`NaiveControlConfig()` disables nothing, so an unconfigured control behaves
exactly like the reference. Every weakness is explicit and opt-in.

P4 added only the missing naive controls:

| Weakness | Effect |
|---|---|
| `TRUST_PINNING` | Uses a caller-supplied network verification key instead of the pinned key. |
| `SIGNATURE` | Skips ML-DSA package-signature verification. |
| `IDENTITY_BINDING` | Skips `package.server_id == expected_server_id`. |
| `SIGNING_KEY_ID` | Skips the package signing-key-ID check. |
| `VERSION_POLICY` | Skips the policy version check and the ClientHello version comparison. |
| `SUITE_POLICY` | Skips the policy suite check and the offered-suite comparison. |
| `KEM_KEY_ENCODING` | Skips ML-KEM public-key length and parse validation. |
| `KEM_KEY_ID` | Skips the SHA-256 ML-KEM key-ID binding. |
| `FRESHNESS` | Skips client-side `not_before` / `not_after` validation. |
| `SESSION_BINDING` | Skips session ID, client nonce and resource checks together. |
| `RESOURCE_BINDING` | Skips only the resource/audience comparison, keeping session ID and nonce. |
| `EPOCH_POLICY` | Skips the epoch allow-list. |
| `SERVER_FRESHNESS` | Naive server clamps its clock to the pending session's `not_after`, so the normal freshness comparison passes. |
| `CONSUMED_STATE` | Naive server restores a successfully decapsulated pending session, allowing exact ciphertext replay. |
| `CLIENT_CONSUMED_STATE` | Naive client forgets that it already processed a package, allowing a second package to replace its session keys. |

The P3 payload transformers in `attacks.py` are reused directly. No second
attack harness with different input semantics was created.

## 3. Control-group methodology

For each client-side scenario:

1. A legitimate source package is produced with the test-only server key.
2. The same canonical P3 transformation is applied to that package.
3. The resulting bytes are delivered to:
   - the unchanged protected `RecordingClient`; and
   - an isolated `NaiveControlClient` with only the named protections disabled.
4. The protected outcome, naive outcome, rejection reason, encapsulation
   counter, attacker-completion booleans and cleanup state are recorded.

For server-side scenarios:

1. A legitimate client ciphertext is produced against the server instance.
2. The exact ciphertext is replayed, or delivered after the pending session
   expiry.
3. The same transformation is applied to the protected server and to an
   isolated `NaiveControlServer`.

ML-DSA signatures are randomized by the installed `cryptography` library.
Independent server instances therefore do not produce byte-identical signed
packages. The two server-side cases record separate public payload hashes and
mark `same_payload_for_both: false`, while keeping the same attack
transformation. All client-side cases use the same payload bytes for both
configurations.

A **naive PASS** means the deliberate weakness was successfully exploited. It
is not a security success. A **protected PASS** means the unchanged reference
rejected the attack at the expected check and performed zero encapsulation.

## 4. Configurations

| Configuration | Disabled protections |
|---|---|
| `N1a_signature_only` | `signature` |
| `N1b_signature_and_kem_key_id` | `signature`, `kem_key_id` |
| `N2_trust_pinning_network_key` | `trust_pinning` |
| `N3_identity_binding` | `identity_binding` |
| `N4_suite_policy` | `suite_policy` |
| `N4_version_policy` | `version_policy` |
| `N5_kem_key_id` | `kem_key_id` |
| `N5_suite_policy` | `suite_policy` |
| `N5_identity_binding` | `identity_binding` |
| `N5_version_policy` | `version_policy` |
| `N5_freshness` | `freshness` |
| `N5_epoch_policy` | `epoch_policy` |
| `N5_resource_binding` | `resource_binding` |
| `N6_session_binding` | `session_binding` |
| `N6_freshness` | `freshness` |
| `N6_consumed_state` | `consumed_state` |
| `N6_server_freshness` | `server_freshness` |
| `N6_client_consumed_state` | `client_consumed_state` |
| `N7_resource_binding` | `resource_binding` |
| `N7_session_binding` | `session_binding` |
| `N8_fully_weakened` | all named weaknesses |

`N8` is the only scenario that disables every protection. Every other scenario
disables only the protection needed for its attack.

## 5. Results comparison table

All 23 scenarios passed their expected outcomes. Every protected client-side
rejection recorded encapsulation delta `0`. Every naive client-side acceptance
recorded encapsulation delta `1`.

P4 functional tests: **14 passed**. The existing P0–P3 suite: **183 passed**,
with one unrelated `anyio` deprecation warning. Both runs are captured in
`P4_test_output.txt`.

| ID | Attack | Naive control | Protected reference | Protection tested | Status |
|---|---|---|---|---|---|
| T2 | One ML-KEM public-key byte flipped, original signature retained | Accepted; encapsulated to the substituted key; no private key exists for the flipped key, so decapsulation is not claimed | Rejected `signature_invalid`; zero encapsulation | Signature binding + ML-KEM key-ID binding | PASS |
| T3 | Attacker ML-KEM-768 key substituted, key ID updated, original signature retained | Accepted; encapsulated; attacker decapsulated and derived matching keys; attacker session established | Rejected `signature_invalid`; zero encapsulation | Signed ML-KEM public key | PASS |
| T4 | Attacker ML-DSA-65 signature over substituted package | Accepted; encapsulated; attacker decapsulated and derived matching keys; attacker session established | Rejected `signature_invalid`; zero encapsulation | Independently pinned signing key | PASS |
| T5 | Network-supplied ML-DSA verification-key substitution | Accepted; encapsulated; attacker decapsulated and derived matching keys; attacker session established | Rejected `signature_invalid`; zero encapsulation | Independent trust anchor | PASS |
| T6 | Server-B-signed package claiming server-A identity | Accepted; encapsulated; no attacker KEM key, so decapsulation is not claimed | Rejected `identity_mismatch`; zero encapsulation | Server identity binding | PASS |
| T7a | Validly signed `ML-KEM-512` identifier | Accepted; encapsulated with the 1184-byte ML-KEM-768 key; no ML-KEM-512 operation performed | Rejected `suite_not_allowed`; zero encapsulation | Fixed suite policy | PASS |
| T7b | Validly signed `ML-KEM-1024` identifier | Accepted; encapsulated with the 1184-byte ML-KEM-768 key; no ML-KEM-1024 operation performed | Rejected `suite_not_allowed`; zero encapsulation | Fixed suite policy | PASS |
| T7c | Protocol-version downgrade to version 0 | Accepted; encapsulated | Rejected `protocol_version_mismatch`; zero encapsulation | Fixed version policy | PASS |
| T8a | `key_id` replaced with zeros, trusted-signer re-signature | Accepted; encapsulated | Rejected `key_id_mismatch`; zero encapsulation | ML-KEM key-ID binding | PASS |
| T8b | `kem_algorithm` changed to `ML-KEM-512`, trusted-signer re-signature | Accepted; encapsulated with the 1184-byte ML-KEM-768 key | Rejected `suite_not_allowed`; zero encapsulation | Suite policy | PASS |
| T8c | `server_id` changed to server B, trusted-signer re-signature | Accepted; encapsulated | Rejected `identity_mismatch`; zero encapsulation | Identity binding | PASS |
| T8d | `protocol_version` changed to 0, trusted-signer re-signature | Accepted; encapsulated | Rejected `protocol_version_mismatch`; zero encapsulation | Version policy | PASS |
| T8e | Validity window moved into the past, trusted-signer re-signature | Accepted; encapsulated | Rejected `expired`; zero encapsulation | Freshness | PASS |
| T8f | `epoch` changed from 0 to 1, trusted-signer re-signature | Accepted; encapsulated | Rejected `epoch_not_allowed`; zero encapsulation | Epoch policy | PASS |
| T8g | `resource` changed, trusted-signer re-signature | Accepted; encapsulated | Rejected `resource_mismatch`; zero encapsulation | Resource binding | PASS |
| T9a | Old signed package delivered to a new client session | Accepted; encapsulated | Rejected `session_mismatch`; zero encapsulation | Session/challenge binding | PASS |
| T9b | Signed package delivered after `not_after` | Accepted; encapsulated | Rejected `expired`; zero encapsulation | Freshness window | PASS |
| T9c | Exact client ciphertext replayed after a successful handshake | First accepted; second accepted; replay succeeded | First accepted; second rejected `session_consumed` | Server single-use state | PASS |
| T9d | Client ciphertext delivered after pending-session expiry | First accepted; second rejected `session_consumed`; stale acceptance succeeded | First rejected `session_expired`; second `session_consumed` | Server pending-session freshness | PASS |
| T9e | Second key package in the same client session | First accepted; second accepted and re-encapsulated | First accepted; second rejected `no_pending_session`; second encapsulation delta 0 | Client consumed state | PASS |
| T10a | Package for resource A delivered to a client requesting resource B | Accepted; encapsulated | Rejected `resource_mismatch`; zero encapsulation | Resource/audience binding | PASS |
| T10b | Package from session A reused in a different session A' | Accepted; encapsulated | Rejected `session_mismatch`; zero encapsulation | Session/challenge binding | PASS |
| N8 | Attacker-signed substituted package against the fully weakened configuration | Accepted; encapsulated; attacker decapsulated and derived matching keys; attacker session established | Rejected `signature_invalid`; zero encapsulation | Aggregate risk of all named protections | PASS |

## 6. Attack-by-attack findings

### N1 — KEM public key not authenticated

- **T2:** the protected client rejects the byte-flipped key at signature
  verification before any encapsulation. The naive client accepts the package
  and encapsulates to the substituted key. Because the flipped key has no
  corresponding private key in this test, no attacker decapsulation is claimed.
- **T3:** the protected client still rejects the attacker-generated ML-KEM-768
  key because the original signature no longer covers the changed bytes. The
  naive client accepts it, encapsulates to the attacker key, and the attacker
  decapsulates the ciphertext and derives matching session keys. This is a real
  ML-KEM operation, evidenced only by booleans.

### N2 — Embedded/network-supplied ML-DSA verification key trusted

- **T4/T5:** the protected client uses its pinned server-A key and rejects the
  attacker-signed package with `signature_invalid`. The naive client trusts the
  verification key supplied over the same untrusted channel, accepts the
  package, encapsulates to the attacker KEM key, and the attacker completes the
  handshake with matching keys.

### N3 — Missing server identity binding

- **T6:** the package is validly signed by the pinned server-B key but claims
  server A. The protected client reaches the identity check and rejects with
  `identity_mismatch`. The naive client skips that check and accepts the wrong
  identity. No attacker KEM key is involved; the failure is the identity
  substitution itself.

### N4 — Missing algorithm and version policy

- **T7a/T7b:** the protected client rejects both forbidden identifiers with
  `suite_not_allowed` before encapsulation. The naive client accepts the
  identifiers and encapsulates. No ML-KEM-512 or ML-KEM-1024 cryptographic
  operation is performed; the key bytes remain a 1184-byte ML-KEM-768 key. The
  result demonstrates policy bypass, not a successful different-suite KEM.
- **T7c:** the protected client rejects protocol version 0 with
  `protocol_version_mismatch`. The naive client skips the policy and hello
  version comparisons, accepts the package and encapsulates.

### N5 — Incomplete signed metadata binding

- **T8a–T8g:** each selected field is changed and re-signed by the trusted
  test-only server key, so the signature is valid and the named downstream
  check is isolated. The protected client rejects each case at the expected
  check: `key_id_mismatch`, `suite_not_allowed`, `identity_mismatch`,
  `protocol_version_mismatch`, `expired`, `epoch_not_allowed`, and
  `resource_mismatch`. The corresponding naive configuration accepts and
  encapsulates. No attacker KEM key is involved in these metadata cases.

### N6 — Missing session and freshness binding

- **T9a:** the protected client rejects the stale package at session binding;
  the naive client accepts and encapsulates.
- **T9b:** the protected client rejects the aged package as `expired`; the
  naive client skips the validity window and accepts.
- **T9c:** the protected server consumes the pending session and rejects the
  exact replay with `session_consumed`; the naive server restores the pending
  session and accepts the replay. The attacker does not obtain session keys;
  the demonstrated failure is server acceptance of replayed state.
- **T9d:** the protected server rejects a ciphertext delivered after the
  pending session's expiry with `session_expired`; the naive server clamps its
  clock to `not_after` and accepts the stale ciphertext.
- **T9e:** the protected client rejects a second package with
  `no_pending_session` and performs zero additional encapsulation; the naive
  client forgets its consumed state, accepts the second package, and
  re-encapsulates.

### N7 — Missing resource/audience binding

- **T10a:** with session ID and nonce still matching, the protected client
  rejects the resource-A package for a resource-B request with
  `resource_mismatch`. The naive client drops only the resource comparison and
  accepts.
- **T10b:** the protected client rejects a package from a different session
  with `session_mismatch`; the naive client skips session binding and accepts.
  This is the required T10 cross-session cell and uses the same transformation
  as T9a.

### N8 — Fully weakened configuration

The only full-configuration scenario combines an attacker ML-KEM key, an
attacker ML-DSA signature, a network-supplied verification key, and every
disabled metadata, policy, freshness, session and consumed-state check. The
protected client rejects it with `signature_invalid` and zero encapsulation.
The naive client accepts it, encapsulates to the attacker key, and the attacker
decapsulates and completes with matching session keys. This demonstrates
aggregate risk only; it is not a deployment model.

## 7. Evidence integrity

- `P4_evidence.json` contains per-scenario configuration identifiers,
  disabled-protection lists, payload hashes, protected/naive outcomes,
  rejection reasons, encapsulation counters, attacker-completion booleans,
  cleanup state, and SHA-256 hashes of the relevant source/configuration files.
- Attacker decapsulation and key equality are computed in memory with
  constant-time comparison and recorded only as booleans.
- No private keys, seeds, shared secrets, session keys or confirmation tags are
  written to the evidence or report.
- ML-DSA signatures are randomized, so public payload hashes vary between runs;
  outcomes and rejection reasons are deterministic.

## 8. Limitations and deviations

1. The naive control is a subclass of the reference client/server. It is not an
   independent protocol implementation and must not be used for deployment.
2. The reference `KeyPackage` carries a signing-key identifier, not a full
   embedded ML-DSA verification key. N2 therefore models the naive trust
   assumption as a caller-supplied network verification key. This is the
   closest faithful model without changing the protected package format.
3. ML-KEM-512 is not exposed by the installed backend. T7a/T8b use it only as
   an unsupported identifier; no ML-KEM-512 operation is performed.
4. ML-KEM-1024 is library-supported but forbidden by the fixed E11 policy.
   T7b uses only the identifier; the key bytes remain ML-KEM-768 and no
   ML-KEM-1024 operation is performed.
5. T2 uses a flipped public key with no corresponding private key, so attacker
   decapsulation is not claimed. T3 provides the real attacker-key
   decapsulation evidence.
6. T6 and the T8 metadata cases do not involve an attacker KEM key; their
   security failure is acceptance of the wrong identity or metadata, not
   attacker key establishment.
7. T9c/T9d use independent protected and naive server instances. Because ML-DSA
   signatures are randomized, the two signed packages are not byte-identical;
   each server receives the ciphertext produced against it and applies the same
   replay/expiry transformation. The evidence records separate payload hashes.
8. T9a and T10b exercise the same cross-session transformation under different
   required test identifiers. This overlap is intentional so both the T9 and
   T10 rows are reported.
9. N8 disables server-side weaknesses that are inert in its client-side
   aggregate attack. The scenario demonstrates aggregate client-side risk; it
   does not claim that every server-side weakness was exercised in N8.
10. P4 does not run 100-trial statistics, does not execute the P5 evaluation,
    and makes no statistical or whole-framework security claim.

## 9. Files and reproduction

Created by P4:

- `experiments/E11_key_substitution/p4_harness.py`
- `experiments/E11_key_substitution/run_p4.py`
- `experiments/E11_key_substitution/test_p4.py`
- `experiments/E11_key_substitution/P4_evidence.json`
- `experiments/E11_key_substitution/P4_Report.md`
- `experiments/E11_key_substitution/P4_test_output.txt`

Modified by P4:

- `experiments/E11_key_substitution/naive_control.py` (additional isolated
  naive controls and `NaiveControlServer`)
- `README.md`
- `experiments/E11_key_substitution/README.md`
- `experiments/E11_key_substitution/record_environment.py`
- `experiments/E11_key_substitution/environment.json`

Reproduce:

```powershell
cd D:\EXP
python experiments\E11_key_substitution\run_p4.py
python -m pytest experiments\E11_key_substitution\test_p4.py
python -m pytest
```

## 10. Phase status

| Phase | Status |
|---|---|
| P0 | Complete |
| P1 | Complete |
| P2 | Complete |
| P3 | Complete |
| P4 | Complete |
| P5 | Pending |
| E12 | Pending |
| E13 | Pending |

P4 stops here for review. The P5 100-trial evaluation has not been run.
