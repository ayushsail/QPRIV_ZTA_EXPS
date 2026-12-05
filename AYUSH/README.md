# QPriv-ZTA — E11 Key Substitution Experiment (isolated reference implementation)

This repository contains an **isolated reference implementation of the
key-establishment slice** needed for Experiment E11 (key substitution) of the
QPriv-ZTA research project. It is **not** the full QPriv-ZTA framework and it is
**not** a claim that the framework has been implemented.

Scope of this code:

- Post-quantum key establishment with ML-KEM-768 (FIPS 203).
- Authentication of the ML-KEM key package with ML-DSA-65 (FIPS 204).
- A pinned ML-DSA verification key per `server_id` as the trust anchor.
- Canonical, domain-tagged, unambiguous serialization.
- A fail-closed four-message handshake with an injectable clock, fixed
  suite/version/epoch policy, freshness checks, single-use session state and
  HMAC key confirmation before success.
- An isolated, explicitly opt-in negative-control implementation for P4. It is
  never part of the reference protocol.
- An in-process byte-level MITM attack harness (P3) covering T1–T10 and
  supplementary integrity tests.
- A P4 control-group comparison that runs the same attack transformations
  against the protected reference and against deliberately weakened naive
  variants. Naive PASS means the deliberate weakness was exploited, not that the
  protocol is secure.
- A P5 repeated-trial evaluation: 100 fresh trials for each of the 23 P4
  scenarios against both configurations, raw JSONL trial evidence, aggregate
  statistics, Wilson 95% intervals and the final E11 report.

Behavioural biometrics, fuzzy extraction, zero-knowledge proofs, the ZTA policy
engine, E12 and E13 are **out of scope** here and are not implemented.

## Status

| Phase | Description | Status |
|---|---|---|
| P0 | Environment record, pytest install | Complete |
| P1 | Canonical serialization + ML-KEM/ML-DSA wrappers + unit tests | Complete |
| P2 | Key package, trust store, policy, protected handshake, P2 evidence | Complete |
| P3 | In-process attack harness, T1–T10 + S1–S5, P3 evidence | Complete |
| P4 | Naive negative-control variants, baseline comparison, P4 evidence | Complete |
| P5 | 100-trial runs, raw JSONL, aggregate statistics, final E11 report | Complete |
| E11 | Key substitution experiment (P0–P5) | Complete |
| P6 | Evidence and secret-handling review | Not started |
| E12 | Separate experiment | Pending |
| E13 | Separate experiment | Pending |

## Layout

```text
src/qpriv_zta/canonical.py      Canonical domain-tagged serialization
src/qpriv_zta/crypto.py         ML-KEM-768 / ML-DSA-65 / HKDF / HMAC wrappers
src/qpriv_zta/clock.py          Injectable system/frozen clock
src/qpriv_zta/errors.py         Stable rejection reasons and exception type
src/qpriv_zta/keypackage.py     Signed key package with ML-DSA context binding
src/qpriv_zta/policy.py         Fixed suite/version/epoch/freshness policy
src/qpriv_zta/trust.py          Immutable pinned public-key trust store
src/qpriv_zta/handshake.py      Protected handshake and session-key derivation
src/qpriv_zta/validation.py     Identifier syntax
tests/                          P0/P1/P2/P3 tests (183 passing)
experiments/E11_key_substitution/
    record_environment.py       Reproducible P0–P5 environment capture
    environment.json            Generated environment record
    e11_fixtures.py             Deterministic test-only keys and identifiers
    generate_test_trust_store.py  Writes the public-key-only trust config
    naive_control.py            Isolated P4/P5 negative-control client/server
    p2_evidence.py              P2 evidence generator (deterministic outcomes)
    P2_evidence.json            Generated P2 evidence (no secrets)
    P2_test_output.txt          Captured P2 test run
    P2_Report.md                P2 phase report
    attacks.py                  P3 byte-level attack harness and scenarios
    run_p3.py                   P3 evidence generator
    P3_evidence.json            Generated P3 evidence (no secrets)
    P3_test_output.txt          Captured full-suite output after P3
    P3_Report.md                P3 phase report
    p4_harness.py               P4 naive-vs-protected comparison harness
    run_p4.py                   P4 evidence generator
    test_p4.py                  P4 functional tests
    P4_evidence.json            Generated P4 evidence (no secrets)
    P4_test_output.txt          Captured P4 and full-suite output
    P4_Report.md                P4 phase report
    p5_harness.py               P5 repeated-trial evaluation harness
    run_p5.py                   P5 raw and aggregate evidence generator
    test_p5.py                  P5 functional and evidence-consistency tests
    P5_evidence.json            Generated P5 aggregate evidence (no secrets)
    P5_Report.md                P5 phase report and statistics
    P5_test_output.txt          Captured P5 and integrated-suite output
    E11_Final_Report.md         Final P0–P5 E11 experimental report
    results/raw/P5_trials.jsonl Raw trial-level evidence (no secrets)
configs/E11_trust_store.json    Public-key-only pinned trust anchors
```

## Environment

- Python 3.14.7 (Windows), `cryptography` 49.0.0, OpenSSL 4.0.1.
- No `liboqs` is used. The standard FIPS 203/204 implementations shipped in
  `cryptography` are used instead.
- ML-KEM-512 is **not exposed** by this backend; it is never claimed as tested.

## Run the tests

```powershell
cd D:\EXP
python -m pytest
python -m pytest experiments\E11_key_substitution\test_p4.py
python -m pytest experiments\E11_key_substitution\test_p5.py
python -m pytest tests experiments\E11_key_substitution\test_p4.py experiments\E11_key_substitution\test_p5.py
```

The default `python -m pytest` discovers only `tests/` (183 tests). The
integrated command above adds the P4 and P5 test files explicitly: **183 + 14 +
20 = 217 tests**. The 1 unrelated `anyio` deprecation warning remains.

Regenerate the P2/P3/P4/P5 evidence artefacts and refresh the environment
metadata:

```powershell
python experiments\E11_key_substitution\generate_test_trust_store.py
python experiments\E11_key_substitution\p2_evidence.py
python experiments\E11_key_substitution\run_p3.py
python experiments\E11_key_substitution\run_p4.py
python experiments\E11_key_substitution\run_p5.py
python experiments\E11_key_substitution\run_p5.py --from-raw
python experiments\E11_key_substitution\record_environment.py
```

`run_p5.py` performs the 100-trial evaluation and writes
`results/raw/P5_trials.jsonl` and `P5_evidence.json`. `--from-raw` recomputes
the aggregate evidence from the preserved raw trials without rerunning them.

## Security notes

- All keys in this repository are test-only. Production keys are never used.
- The trust-store configuration contains **public keys only**.
- The trust anchor is a pinned ML-DSA key, not an X.509 certificate chain.
- Private key seeds are never written to configuration files or logs.
- Private key objects redact themselves in `repr()`.
- P2/P3/P4/P5 evidence records only public transcript hashes, rejection reasons,
  counters, booleans, trial identifiers and key lengths; session keys, shared
  secrets, private keys, seeds and confirmation tags are not written.
- `naive_control.py` is an explicitly opt-in P4/P5 test control that disables
  named checks. It is not the reference protocol and must not be used for
  security claims. The P4 comparison and P5 repeated-trial evaluation run it
  only against the same attack transformations used against the protected
  reference.
- The P3 attack harness, the P4 comparison and the P5 repeated-trial evaluation
  are in-process byte-level message transformers, not live network/TLS
  penetration tests.
- P5 is a repeated software protocol evaluation. Its 100 trials per scenario are
  not 100 independent production systems or human subjects. The Wilson 95%
  intervals describe only the observed frequency in this harness and do not
  establish a real-world attack probability.
- P5 found one payload-dependent T2 exception: one of 100 byte-flip trials
  produced an invalid ML-KEM encoding, which the naive control still rejected
  because the T2 control leaves the KEM encoding check enabled. The evidence is
  preserved and the exception is reported; the expected outcome was not changed.
- E12 and E13 have not been started.
