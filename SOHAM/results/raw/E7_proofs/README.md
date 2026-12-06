# E7 proof evidence

These files are the final Groth16 proofs from the E7 benchmark run. They contain
only public group elements and public signals; no private witness is included.

- `valid_enrolled.proof.json`, `valid_enrolled.public.json`
- `valid_fresh_within_radius.proof.json`, `valid_fresh_within_radius.public.json`
- `tampered_proof_point.proof.json` — a valid proof with one G1 coordinate
  incremented; verification must fail.
- `tampered_public_nonce.public.json` — the valid enrolled proof's public
  signals with the nonce changed; verification must fail.

Verify a valid proof from the repository root:

```powershell
node circuits\node_modules\snarkjs\build\cli.cjs groth16 verify `
  artifacts\e7\setup\verification_key.json `
  results\raw\E7_proofs\valid_enrolled.public.json `
  results\raw\E7_proofs\valid_enrolled.proof.json
```

Verify that a tampered proof is rejected:

```powershell
node circuits\node_modules\snarkjs\build\cli.cjs groth16 verify `
  artifacts\e7\setup\verification_key.json `
  results\raw\E7_proofs\valid_enrolled.public.json `
  results\raw\E7_proofs\tampered_proof_point.proof.json
```

The invalid-witness cases fail during witness generation and therefore have no
proof file; their rejection stages and messages are recorded in
`results/raw/E7_zkp.csv`.
