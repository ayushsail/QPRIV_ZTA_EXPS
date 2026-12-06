# E10 — Database compromise evaluation for QPriv-ZTA

- **Run ID:** `E10-20261206T085721.006935Z`
- **Database dump SHA-256:** `8969ce13fb9dae964c135ac990f194ae7c09efd59d9f83bff055b5a681c5504a`
- **Database dump:** `C:\Users\SOHAM\qpriv-zta-experiments\results\raw\database_dumps\E10_database_dump_20261206T085721.006935Z.json`
- **Results CSV:** `C:\Users\SOHAM\qpriv-zta-experiments\results\raw\E10_database_compromise.csv`

## 1. Executive summary

E10 evaluates what an attacker who compromises the QPriv-ZTA authentication server's database can infer or recover about enrolled accounts. Three attacker scenarios are measured: database only, database plus the device-held test secret ``s``, and database plus public protocol artifacts (ML-DSA public key, KEM metadata, ZKP verification key, public circuit).

The central finding is that **the device secret is the critical missing piece**. Without ``s``, a database-only attacker cannot verify any codeword guess against the stored commitment ``C = Poseidon(c || s)``: Poseidon preimage resistance provides no verification oracle. With ``s``, an offline brute-force over the 2^18 BCH(63,18,21) codewords recovers the enrolled codeword (breaking the commitment), but full impersonation still requires the enrolled helper data ``P``, which is client-side only and independently protected by ``helper_hash = Poseidon(P)``. Public protocol artifacts alone enable neither recovery nor forgery.

## 2. Scope and trust model

E10 uses only synthetic test accounts and test secrets created with the real project implementation (``qpriv_zta.behaviour.fuzzy.enroll`` and the frozen E7 commitment construction). No real user credentials, raw biometric records, or production databases are used. Device secrets and private keys never appear in the results tree.

The server-side storage model, frozen by E7/E9, stores only public values: commitment ``C``, helper hash ``Hp``, quantizer metadata, public parameters and the account pseudonym. The device secret ``s``, helper data ``P``, codeword ``c`` and raw behavioural samples are never stored on the server.

## 3. Attacker scenarios

| Scenario | Attacker knowledge | Device secret | Public artifacts |
|---|---|---|---|
| database_only | Database only | — | — |
| database_plus_device_secret | Database + device secret | — | — |
| database_plus_public_artifacts | Database + public protocol artifacts | — | — |

### Scenario 1 — Database only

The attacker receives the server record: commitment ``C``, helper hash ``Hp``, quantizer metadata, public parameters and the account pseudonym. The attacker does **not** receive the device secret ``s``, raw behavioural samples, helper data, codeword or client private keys.

Because ``C = Poseidon(c || s)``, verifying a codeword guess requires ``s``. Without it there is no verification oracle, and Poseidon preimage resistance prevents recovering ``c`` or ``P`` from ``C`` or ``Hp``. Guessing success is therefore zero and cannot be measured against an oracle.

### Scenario 2 — Database + device secret

The attacker receives the complete server record **plus** the device-held test secret ``s`` (two 128-bit limbs). This is the only scenario with a verification oracle: for each of the 2^18 BCH(63,18,21) codewords ``c'``, the attacker computes ``Poseidon(c' || s)`` and compares it to the stored ``C``. A match recovers the enrolled codeword.

Codeword recovery **does** break the commitment, but it is **not** sufficient for impersonation. A valid Groth16 proof witness additionally requires the enrolled helper data ``P`` (63 bits) such that ``Poseidon(P) == Hp``. ``P`` is client-side only and is not derivable from ``Hp`` (preimage resistance), so full impersonation is not possible from a database compromise alone.

### Scenario 3 — Database + public protocol artifacts

The attacker receives the database plus the ML-DSA public key, KEM metadata, ZKP verification key and public circuit. Public verification data is **not** secret and is never assumed to be. None of these artifacts reveal ``s`` or ``P``, so this scenario behaves identically to Scenario 1: no verification oracle, no recovery, no forgery.

## 4. Stage-wise / per-scenario results

| Scenario | Accounts | With oracle | Codeword recovered | Commitment verified | Template recovered | Impersonation | Guesses tested |
|---|---|---|---|---|---|---|---|
| database_only | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| database_plus_device_secret | 3 | 3 | 1 | 3 | 1 | 0 | 262146 |
| database_plus_public_artifacts | 3 | 0 | 0 | 0 | 0 | 0 | 0 |

Rates are computed over the synthetic test accounts in the run. A commitment verification success of 100% means the verification oracle works (every submitted guess can be confirmed), not that every guess is correct.

## 5. Measurements by scenario

| Metric | Database only | Database + device secret | Database + public artifacts |
|---|---|---|---|
| Verification oracle available | 0/3 (0.0%) | 3/3 (100.0%) | 0/3 (0.0%) |
| Codeword recovered (template) | 0/3 (0.0%) | 1/3 (33.3%) | 0/3 (0.0%) |
| Commitment verification success | 0/3 (0.0%) | 3/3 (100.0%) | 0/3 (0.0%) |
| Template recovery success | 0/3 (0.0%) | 1/3 (33.3%) | 0/3 (0.0%) |
| Impersonation success | 0/3 (0.0%) | 0/3 (0.0%) | 0/3 (0.0%) |

## 6. Limitations

- **Database only (database_only):** no device secret s: C = Poseidon(c || s) cannot be verified; no verification oracle; helper_data P is client-side only and is not derivable from helper_hash (Poseidon preimage resistance). A database compromise even with the device secret s cannot build a valid proof witness.
- **Database + device secret (database_plus_device_secret):** public protocol artifacts are not required to verify against C when s is known; they add no recovery capability; helper_data P is client-side only and is not derivable from helper_hash (Poseidon preimage resistance). A database compromise even with the device secret s cannot build a valid proof witness.
- **Database + public protocol artifacts (database_plus_public_artifacts):** no device secret s: C = Poseidon(c || s) cannot be verified; no verification oracle; helper_data P is client-side only and is not derivable from helper_hash (Poseidon preimage resistance). A database compromise even with the device secret s cannot build a valid proof witness.

- Only synthetic test accounts are used; results do not estimate a production false-accept or compromise rate.
- The full 2^18 codeword brute-force was executed for one representative account to demonstrate recovery; other accounts confirm the verification oracle with a single hash. The attack is offline and parallelizable.
- Full impersonation would additionally require the client-side helper data ``P`` (a client-device compromise), which is outside the database-compromise threat model.

## 7. Reproducibility

```powershell
$env:PYTHONPATH='src'
.venv\Scripts\python.exe scripts\run_e10.py --config configs\e10_config.yaml
.venv\Scripts\python.exe scripts\summarize_e10.py --config configs\e10_config.yaml
```

## 8. Conclusion

E10 shows that database compromise of the QPriv-ZTA server does **not**, by itself, compromise enrolled accounts. Without the device secret ``s``, the commitment ``C = Poseidon(c || s)`` has no verification oracle and the helper hash ``Hp = Poseidon(P)`` is one-way, so neither codeword recovery nor impersonation is possible. Public protocol artifacts add no capability. With ``s``, the codeword (and hence the commitment) is recoverable offline, but impersonation still requires the client-side helper data ``P``. The device secret and helper data must therefore both be protected; losing either alone is insufficient for full account compromise, while losing both (a client-device compromise) is.

