# E11 — P2 Report: Protected Key Package and Handshake

**Status:** P2 complete. P3–P5 remain pending.

**Scope:** This is the isolated E11 key-establishment reference implementation.
It is not the full QPriv-ZTA framework, and it makes no claim about the complete
system.

## 1. Files added or changed

### Added — reference protocol

| File | Purpose |
|---|---|
| `src/qpriv_zta/clock.py` | `Clock` protocol, `SystemClock`, deterministic `FrozenClock` |
| `src/qpriv_zta/errors.py` | `ProtocolRejection` and stable `Reason` codes |
| `src/qpriv_zta/validation.py` | `server_id` / resource identifier syntax |
| `src/qpriv_zta/policy.py` | Fixed version, suite, epoch and freshness policy |
| `src/qpriv_zta/trust.py` | Immutable pinned public-key trust store |
| `src/qpriv_zta/keypackage.py` | Canonical 13-field key package and envelope |
| `src/qpriv_zta/handshake.py` | ClientHello, ClientCiphertext, ServerFinished, `Client`, `Server`, transcript KDF and confirmations |

### Added — tests and experiment artefacts

| File | Purpose |
|---|---|
| `tests/test_trust.py` | Pin lookup, immutability, strict public-key-only config |
| `tests/test_keypackage.py` | Field schema, canonical round-trip, context-bound signature |
| `tests/test_handshake.py` | Protected handshake, fail-closed checks, counters, cleanup |
| `tests/test_naive_control_scaffold.py` | Opt-in negative-control scaffold is strict by default |
| `experiments/E11_key_substitution/e11_fixtures.py` | Deterministic test-only keys and identifiers |
| `experiments/E11_key_substitution/generate_test_trust_store.py` | Writes public-key-only trust config |
| `experiments/E11_key_substitution/naive_control.py` | Isolated P3/P4 negative-control scaffold |
| `experiments/E11_key_substitution/p2_evidence.py` | P2 evidence generator (deterministic outcomes) |
| `experiments/E11_key_substitution/P2_evidence.json` | Generated P2 evidence (no secrets) |
| `experiments/E11_key_substitution/P2_test_output.txt` | Captured full test run |
| `configs/E11_trust_store.json` | Public-key-only pinned trust anchors |

### Changed

| File | Change |
|---|---|
| `src/qpriv_zta/crypto.py` | Optional FIPS 204 `context` on `sign` / `verify_signature`; existing calls unchanged |
| `pytest.ini` | Adds `experiments/E11_key_substitution` to `pythonpath` |
| `experiments/E11_key_substitution/record_environment.py` | Hashes all P0–P2 source, test and config files |
| `experiments/E11_key_substitution/environment.json` | Regenerated environment record |
| `README.md`, `experiments/E11_key_substitution/README.md` | P2 status and layout |

## 2. Architecture

### 2.1 Message flow

```text
Client -> Server : ClientHello
Server -> Client : SignedKeyPackage
Client -> Server : ClientKemCiphertext + ClientFinished
Server -> Client : ServerFinished
```

The client is the encapsulating party. The server creates one ephemeral
ML-KEM-768 key pair per handshake and holds it only in pending session state.

### 2.2 Trust anchor

The trust store maps `server_id` to a locally configured ML-DSA-65 public key.
There is no method to add, replace or remove a pin at runtime. The client always
looks up the pin for the identity it requested; it never reads a verification
key from the network. This is public-key pinning, **not** X.509 or certificate
chain validation.

The JSON configuration must contain exactly `format` and `servers`. Server
entries are hex-encoded public keys with no seeds or private material. Duplicate
JSON keys, wrong lengths, non-hex values and extra top-level fields are
rejected.

### 2.3 Signed key package

The canonical package binds all of the following:

1. `server_id`
2. `signing_key_id` — SHA-256 of the pinned ML-DSA public key
3. `session_id`
4. `client_nonce`
5. `resource` / audience
6. `protocol_version`
7. `kem_algorithm`
8. `sig_algorithm`
9. `kem_public_key`
10. `key_id` — SHA-256 of the ML-KEM public key
11. `not_before`
12. `not_after`
13. `epoch`

The ML-DSA signature covers the complete canonical package bytes with the FIPS
204 context string exactly:

```text
QPriv-ZTA-E11-KeyPackage-v1
```

The 27-byte context was exercised directly against `cryptography` 49.0.0.
Correct-context verification succeeds; `None`, empty and wrong contexts are
rejected. Contexts of 255 bytes work and 256 bytes raise `ValueError`.

### 2.4 Client validation order

Encapsulation is reached only after every step succeeds:

1. Decode the canonical envelope and package.
2. Look up the pinned key for the **client-requested** `server_id`.
3. Verify the ML-DSA signature under that pinned key with the dedicated context.
4. Check `package.server_id == expected server_id`.
5. Check `signing_key_id == pinned key id`.
6. Check package protocol version against policy and against the ClientHello.
7. Check KEM/signature suites against the fixed policy and the offer.
8. Check the ML-KEM public-key length and parseability.
9. Recompute `key_id` from the received key bytes and compare in constant time.
10. Check `not_before < not_after`, maximum lifetime, not-yet-valid and expiry.
11. Check session ID, client nonce and resource binding.
12. Check the epoch against the allowed set.
13. **Only now** increment `encapsulation_calls` and encapsulate.

### 2.5 Transcript and key derivation

The transcript is the canonical domain-tagged structure containing the exact
transmitted bytes of:

- the ClientHello,
- the signed key-package envelope,
- the ML-KEM ciphertext.

Its SHA-256 hash is the HKDF-SHA256 salt. HKDF uses the ML-KEM shared secret as
IKM and distinct `info` labels to derive four 32-byte keys:

- `c2s-traffic`
- `s2c-traffic`
- `client-confirmation`
- `server-confirmation`

### 2.6 Key confirmation and session cleanup

`ClientFinished` and `ServerFinished` are HMAC-SHA256 tags over a
direction-specific label plus the transcript hash. Comparison uses a
constant-time equality helper. Success requires both confirmations.

- The client clears its pending state on success, rejection, timeout and any
  exception.
- The server removes the pending session and marks it consumed after the
  session ID is resolved but before validating message lengths or checking the
  client confirmation, so a failed or replayed message cannot be retried.
- The ephemeral KEM private key reference is cleared in a `finally` block.
- `expire_pending()` sweeps timed-out server sessions and marks them consumed.

### 2.7 Negative-control scaffold

`experiments/E11_key_substitution/naive_control.py` subclasses the reference
client and can disable named checks for P3/P4 only. It is strict by default,
requires an explicit `NaiveControlConfig`, and the reference `src/` modules
contain no insecure switch. It is not part of the protocol and is not exercised
by P2 attack tests.

## 3. Actual test output

Full captured output is in `experiments/E11_key_substitution/P2_test_output.txt`:

```text
============================= test session starts =============================
platform win32 -- Python 3.14.7, pytest-9.2.0, pluggy-1.7.0
rootdir: D:\EXP
configfile: pytest.ini
testpaths: tests
plugins: anyio-4.14.0
collected 166 items

tests\test_canonical.py ........................................         [ 24%]
tests\test_crypto_smoke.py ....................................          [ 45%]
tests\test_handshake.py .............................................    [ 72%]
tests\test_keypackage.py .......................                         [ 86%]
tests\test_naive_control_scaffold.py .....                               [ 89%]
tests\test_trust.py .................                                    [100%]

============================== warnings summary ===============================
C:\Users\Ayush\AppData\Local\Programs\Python\Python314\Lib\site-packages\anyio\pytest_plugin.py:14
  C:\Users\Ayush\AppData\Local\Programs\Python\Python314\Lib\site-packages\anyio\pytest_plugin.py:14: PytestRemovedIn10Warning: _pytest.python.CallSpec2 has been renamed to CallSpec.
  The CallSpec2 alias will be removed in pytest 10.
  Update imports to use CallSpec instead.
  See https://docs.pytest.org/en/stable/deprecations.html#callspec2-renamed
    from _pytest.python import CallSpec2

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
======================= 166 passed, 1 warning in 0.65s ========================
```

The warning is from the third-party `anyio` pytest plugin and is unrelated to
this implementation.

## 4. P2 evidence

Generated by `experiments/E11_key_substitution/p2_evidence.py` with a frozen
clock and deterministic test-only keys, identifiers and KEM seeds. ML-DSA
signatures are randomized by the installed library, so the public transcript
hash changes between runs while every outcome, reason code and counter is
stable. The JSON contains no private keys, seeds, shared secrets, session keys
or confirmation tags.

### 4.1 Key agreement (no secrets)

| Check | Result |
|---|---|
| Legitimate handshake accepted | yes |
| Client/server transcript hashes equal | yes |
| Transcript hash (public, SHA-256) | recorded as `legitimate_handshake.transcript_hash_hex` in `P2_evidence.json`; it varies between runs because ML-DSA signatures are randomized |
| `c2s` keys equal on both sides | yes |
| `s2c` keys equal on both sides | yes |
| Client-confirmation keys equal | yes |
| Server-confirmation keys equal | yes |
| All four keys 32 bytes | yes |
| All four keys distinct | yes |

Only equality booleans and key lengths are recorded, not key bytes.

### 4.2 Confirmation results

| Case | Result |
|---|---|
| Legitimate `ClientFinished` verified by server | yes |
| Legitimate `ServerFinished` accepted by client | yes |
| Tampered client confirmation tag | rejected, `confirmation_failed` |
| Tampered ML-KEM ciphertext (implicit rejection) | rejected, `confirmation_failed` |
| Tampered server confirmation tag | rejected, `confirmation_failed` |
| Replay after confirmation failure | rejected, `session_consumed` |

### 4.3 Encapsulation counter results

The legitimate handshake reports `encapsulation_calls == 1`. All 13 rejection
cases report `encapsulation_calls == 0` and `encapsulation_delta == 0`:

| Case | Reason | Encapsulation calls |
|---|---|---|
| Wrong session ID | `session_mismatch` | 0 |
| Wrong client nonce | `nonce_mismatch` | 0 |
| Wrong resource | `resource_mismatch` | 0 |
| Identity mismatch | `identity_mismatch` | 0 |
| Tampered signature | `signature_invalid` | 0 |
| ML-KEM key replaced, original signature | `signature_invalid` | 0 |
| Key ID mismatch | `key_id_mismatch` | 0 |
| Expired package | `expired` | 0 |
| Not-yet-valid package | `not_yet_valid` | 0 |
| Disallowed epoch | `epoch_not_allowed` | 0 |
| ML-KEM-1024 package | `suite_not_allowed` | 0 |
| Malformed encoding | `malformed_encoding` | 0 |
| Unknown server identity | `unknown_server` | 0 |

### 4.4 Cleanup results

| Scenario | Result |
|---|---|
| Success | client pending `false`; server pending `0` |
| Rejected package | client pending `false`; server abort returns pending to `0` |
| Client timeout | `expire_pending()` returns `true`; client pending `false` |
| Server timeout | `session_expired`; server pending `0` |
| Expiry sweep | 1 expired session; server pending `0` |
| Confirmation failure | server pending `0`; replay gives `session_consumed` |
| Malformed ciphertext for a pending session | state consumed; replay gives `session_consumed` |

## 5. Limitations and non-claims

- This is an in-process reference protocol, not a live network or TLS
  penetration test.
- The trust anchor is a pinned public key per `server_id`; certificate-chain
  validation, revocation and CA semantics are out of scope.
- The suite and version are fixed. There is no negotiation or fallback.
  ML-KEM-512 is only an unsupported identifier; ML-KEM-1024 is supported by the
  library but forbidden by policy.
- No formal verification or timing side-channel analysis was performed.
  Constant-time comparison is used for tags and key IDs, but Python and OpenSSL
  do not provide a formal timing guarantee here.
- ML-KEM implicit rejection is not distinguished from a wrong confirmation tag;
  both fail as `confirmation_failed`.
- The P3 attack matrix and the P4 negative-control measurements are not
  implemented in P2.
- P2 evidence uses deterministic test-only material and does not describe
  production key management.
- The workspace is not a Git repository, so no commit hash is available.

## 6. Rerun commands

From `D:\EXP`:

```powershell
python -m pytest
python experiments\E11_key_substitution\generate_test_trust_store.py
python experiments\E11_key_substitution\p2_evidence.py
python experiments\E11_key_substitution\record_environment.py
```

Expected canonical output:
`166 passed, 1 warning` and
`legitimate accepted: True | rejections as expected: True | rejection count: 13`.
