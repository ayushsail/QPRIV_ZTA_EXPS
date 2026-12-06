# E11 - Key Substitution Experiment

Isolated reference implementation, P3 attack harness, P4 negative-control
comparison and P5 repeated-trial evaluation for **E11** of the QPriv-ZTA
research project. This directory contains the attack simulations, test runners,
machine-readable evidence and phase reports.

## Current phase: P5 complete

E11 P0–P5 is complete. P6 (evidence and secret-handling review) has not
started, and E12/E13 have not been started.

Implemented so far:

- **P0:** environment capture (`record_environment.py` -> `environment.json`).
- **P1:** canonical serialization and ML-KEM-768 / ML-DSA-65 wrappers, with unit
  tests for round-trips, malformed inputs, encoding ambiguity and domain
  separation.
- **P2:** signed key package, pinned trust store, fixed policy, protected
  four-message handshake, injectable clock, transcript-bound key derivation,
  HMAC key confirmation, encapsulation counter, single-use session cleanup and
  a P2 evidence artefact.
- **P3:** in-process byte-level attack harness covering T1-T10 plus supplementary
  integrity tests S1-S5, with per-test evidence and pytest assertions.
- **P4:** isolated naive negative controls N1-N8 and a control-group comparison
  that runs the same attack transformations against the protected reference and
  the weakened variants. All 23 P4 scenarios passed their expected outcomes.
- **P5:** 100 fresh trials for each of the 23 P4 scenarios against both the
  protected reference and the corresponding naive control, with raw JSONL trial
  evidence, aggregate statistics, Wilson 95% intervals and the final E11 report.

Evidence files:

- `P2_Report.md` - P2 phase report, architecture and results.
- `P2_evidence.json` - P2 public transcript hash, rejection reasons, counters
  and booleans only.
- `P2_test_output.txt` - captured P2 full-suite output.
- `P3_Report.md` - P3 harness design, T1-T10/S1-S5 results and limitations.
- `P3_evidence.json` - generated P3 evidence. It contains no keys, seeds,
  shared secrets, session keys or tags.
- `P3_test_output.txt` - captured full-suite output after P3.
- `P4_Report.md` - P4 control-group design, N1-N8 results and limitations.
- `P4_evidence.json` - generated P4 evidence. It contains configuration IDs,
  payload hashes, outcomes, reasons, counters and booleans only.
- `P4_test_output.txt` - captured P4 functional-test and full-suite output.
- `P5_Report.md` - P5 repeated-trial design, statistics, confidence intervals,
  the documented T2 encoding exception and limitations.
- `P5_evidence.json` - generated P5 aggregate evidence. Every count is
  derivable from the raw JSONL trials.
- `results/raw/P5_trials.jsonl` - one line per trial, with public outcome
  metadata only.
- `P5_test_output.txt` - captured P5 functional-test and integrated-suite
  output.
- `E11_Final_Report.md` - final P0-P5 E11 experimental report.
- `naive_control.py` - isolated P4/P5 negative-control client/server. It removes
  named checks only when explicitly configured and is excluded from the
  reference protocol.
- `p4_harness.py`, `run_p4.py`, `test_p4.py` - P4 comparison harness, evidence
  generator and functional tests.
- `p5_harness.py`, `run_p5.py`, `test_p5.py` - P5 repeated-trial harness, raw
  and aggregate evidence generator, and functional/consistency tests.

Not yet implemented:

- **P6:** evidence and secret-handling review.
- **E12:** pending; not started.
- **E13:** pending; not started.

## Run the tests

From the repository root (`D:\EXP`):

```powershell
python -m pytest
python -m pytest experiments\E11_key_substitution\test_p4.py
python -m pytest experiments\E11_key_substitution\test_p5.py
python -m pytest tests experiments\E11_key_substitution\test_p4.py experiments\E11_key_substitution\test_p5.py
```

The default `python -m pytest` discovers only `tests/` and reports **183
passed**. The integrated command explicitly includes the P4 and P5 test files:
**183 + 14 + 20 = 217 passed**. There is 1 unrelated `anyio` deprecation
warning.

## Regenerate P2/P3/P4/P5 artefacts

```powershell
python experiments\E11_key_substitution\generate_test_trust_store.py
python experiments\E11_key_substitution\p2_evidence.py
python experiments\E11_key_substitution\run_p3.py
python experiments\E11_key_substitution\run_p4.py
python experiments\E11_key_substitution\run_p5.py
python experiments\E11_key_substitution\run_p5.py --from-raw
python experiments\E11_key_substitution\record_environment.py
```

`generate_test_trust_store.py` writes public keys only. `p2_evidence.py` uses a
frozen clock and deterministic test-only material, then writes
`P2_evidence.json`. `run_p3.py` runs the in-process attack harness and writes
`P3_evidence.json`. `run_p4.py` runs the naive-vs-protected comparison and
writes `P4_evidence.json`. `run_p5.py` runs 2,300 fresh trials and writes
`results/raw/P5_trials.jsonl` plus `P5_evidence.json`; `--from-raw` recomputes
the aggregate evidence from the preserved raw trials without rerunning them.
`record_environment.py` refreshes the environment record and hashes every
P0-P5 source, test and configuration file.

## P2 behaviour in one paragraph

The server signs a canonical key package with ML-DSA-65 using the context string
`QPriv-ZTA-E11-KeyPackage-v1`. The client looks up the pinned ML-DSA key for the
server identity it requested, verifies the signature and every package field,
and only then encapsulates to the ML-KEM-768 key. Encapsulation is counted, so
a rejected package must leave the counter at zero. The transcript is SHA-256
over the exact canonical ClientHello, signed key package and ML-KEM ciphertext;
HKDF-SHA256 derives four domain-separated keys. Both confirmation tags are
HMACs checked in constant time, and success requires both. Pending state is
cleared on success, rejection, timeout and exception; the server marks a session
consumed before checking the client confirmation.

## P3 behaviour in one paragraph

P3 treats the attacker as an in-process transformer of the canonical handshake
bytes. It flips or replaces ML-KEM public keys, generates attacker ML-KEM and
ML-DSA keys, re-signs packages with the trusted test-only signer to model
semantic misbinding, swaps packages across servers/resources/sessions, advances
an injectable clock, and replays old packages, ciphertexts and confirmations.
The protected client still rejects every attack at the expected check and never
encapsulates on rejection. `RecordingClient` only records which checks were
reached; it delegates every check to the P2 reference implementation unchanged.

## P4 behaviour in one paragraph

P4 reuses the P3 payload transformers and runs each attack twice: once against
the unchanged protected reference and once against an isolated naive control
with only the named protection disabled. The naive controls cover missing KEM
key authentication, network-supplied verification-key trust, missing identity
binding, suite/version policy bypass, incomplete signed-metadata validation,
missing client/server freshness and consumed-state checks, and missing
resource/session binding. All 23 scenarios matched their expected outcomes:
the protected reference rejected every attack at the expected check, while the
corresponding naive control accepted only where its named protection was
disabled. T3, T4, T5 and N8 additionally show real attacker ML-KEM
decapsulation and matching derived keys, recorded only as booleans.

## P5 behaviour in one paragraph

P5 repeats every P4 scenario 100 times with fresh session identifiers, client
nonces and ephemeral ML-KEM server key pairs. Each trial runs the same logical
attack against the protected reference and the corresponding naive control.
Across 2,300 trials the protected reference accepted 0 attacks and rejected
every trial at the expected check with zero attack encapsulation. The naive
controls accepted 2,299 of 2,300 trials. The single exception was T2: one
byte-flip produced an invalid ML-KEM public-key encoding, which the naive
control still rejected because the T2 control leaves the KEM encoding check
enabled. That trial is preserved as an unexpected naive outcome with reason
`kem_key_invalid`; the expected outcome was not changed. T3, T4, T5 and N8
produced real attacker decapsulation and matching derived keys in all 100
trials each, recorded only as booleans.

## Scope and security notes

- This is **not** the full QPriv-ZTA framework. Behavioural biometrics, fuzzy
  extraction, ZKP and the ZTA policy engine are out of scope for E11.
- All keys are test-only. The trust-store configuration contains public keys
  only; private seeds are never written to configuration or logs.
- The trust anchor is a pinned ML-DSA public key per `server_id`. This is
  public-key pinning, not X.509 certificate-chain validation.
- ML-KEM-512 is only ever an unsupported identifier; no ML-KEM-512 operation is
  performed. ML-KEM-1024 is library-supported but forbidden by the fixed E11
  policy. P3/P4/P5 test both only as identifier-level policy cases.
- `naive_control.py` is a deliberately insecure test control for P4/P5 only. It
  must never be described as the real protocol or used for security claims.
- P4/P5 naive acceptance means the deliberate weakness was exploited; it is not
  a security success.
- P5 is a repeated software protocol evaluation, not a real-world estimate of
  attack success probability. The 100 trials per scenario are not 100
  independent production systems or human subjects. The Wilson 95% intervals
  describe only the observed frequency in this harness.
- Attacks are modelled as in-process message transformations between a
  simulated client and server. This is not a live network or TLS penetration
  test.
- E12 and E13 have not been started.
