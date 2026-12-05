# E7 zero-knowledge proof statement

This document freezes the statement proved by `circuits/qpriv_auth.circom`. It
is reproduced in `E7_REPORT.md`.

## Relation

The prover knows:

- `w_prime[63]`: the freshly quantized behavioural word;
- `codeword[63]`: a BCH codeword reconstructed by the client;
- `helper_data[63]`: the enrolled helper data `P`;
- `secret_hi`, `secret_lo`: two 128-bit limbs of the device secret.

The prover also derives `e[63]` in-circuit. The relation is:

```text
e           = w_prime XOR helper_data XOR codeword
H * codeword = 0                         (BCH parity check over GF(2))
wt(e)       <= t = 8
commitment  = Poseidon(DOMAIN_COMMIT, pack(codeword), secret_hi, secret_lo)
helper_hash = Poseidon(DOMAIN_HELPER, pack(helper_data))
context_tag = Poseidon(DOMAIN_CONTEXT, commitment, helper_hash, nonce,
                       session_id, resource_id, transcript_hi, transcript_lo,
                       protocol_tag)
```

`pack` places bit `i` at weight `2^i`. The BCH code is the frozen primitive
binary `[63,18,21]` code over GF(2^6) with primitive polynomial
`x^6 + x + 1`, designed distance 17 and correction radius `t = 8`. Its
systematic parity-check matrix is `H = [P^T | I_45]`. The exact minimum
distance 21 is verified by exhaustive enumeration of all `2^18` codewords.

## Public inputs

The Groth16 public signal vector, in circuit declaration order, is:

1. `commitment`
2. `helper_hash`
3. `nonce`
4. `session_id`
5. `resource_id`
6. `transcript_hi`
7. `transcript_lo`
8. `protocol_tag`
9. `context_tag`

`transcript_hi` and `transcript_lo` are the high and low 128-bit halves of a
SHA-256 digest of the ML-KEM transcript. `protocol_tag` is the ASCII tag
`QPZTA-E7`.

## Private witness

`w_prime[63]`, `helper_data[63]`, `codeword[63]`, `secret_hi`, `secret_lo`.
`e[63]` and the packed codeword/helper values are derived inside the circuit.

The helper data is kept private in this variant. The verifier sees only
`helper_hash` and must obtain the enrolled `(commitment, helper_hash)` pair
from an authenticated directory and pin it.

## What the proof does and does not establish

The proof establishes that the private witness satisfies the code-offset
relation, that the supplied codeword is a valid BCH codeword, that the error
weight is at most eight, and that the commitment, helper-data hash and context
tag are correctly bound.

The proof does **not** establish that:

- the client actually ran the BCH decoder, or used the canonical decoding
  rule;
- `w_prime` came from a live human or a genuine behavioural sample;
- the client is honest, uncompromised, or free of malware;
- the verifier selected the correct enrolled commitment for the account;
- the proof is post-quantum secure.

Because the code has minimum distance 21 and `2t = 16 < 21`, at most one
codeword lies within Hamming distance `t` of a received word. The circuit
therefore verifies a uniquely determined codeword when the relation holds, but
it still trusts the client to supply the codeword produced by its local
decoder. A client that retains `codeword` and the device secret can forge
proofs for fresh contexts without a new behavioural sample; that is the
device-secret boundary, not a property this circuit can remove.

## Trusted setup

The benchmark uses Groth16 over BN254 with a local single-machine
powers-of-tau and phase-2 contribution. It is a research setup, not a
production multi-party ceremony. Any change to the circuit, BCH matrix,
Poseidon parameters, domain tags or public-input order invalidates the
proving and verification keys. Groth16 is a classical pairing-based proof
system and is not post-quantum secure.
