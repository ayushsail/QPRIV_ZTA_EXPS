"""Fuzzy reconstruction for E9 using the frozen E7 BCH code-offset relation.

Enrolment turns the quantized enrolment timing word into:

    helper_data = w XOR codeword
    codeword    = BCH.encode(random 18-bit key)
    commitment  = Poseidon(DOMAIN_COMMIT, pack(codeword), secret_hi, secret_lo)

At authentication the client computes w' from the fresh sample, receives
``w' XOR helper_data``, decodes it, and accepts only if the recovered codeword
matches the enrolled codeword. The E7 circuit then proves the same relation.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from qpriv_zta.crypto.bch import BCH_63_18_21, T, hamming_distance, hamming_weight
from qpriv_zta.crypto.commitment import commitment, helper_hash

DOMAIN_KEY_BITS = 18


def _xor_bits(left: tuple[int, ...], right: tuple[int, ...]) -> tuple[int, ...]:
    if len(left) != len(right):
        raise ValueError("bit vectors must have equal length")
    return tuple(int(a) ^ int(b) for a, b in zip(left, right))


@dataclass(frozen=True)
class FuzzyEnrollment:
    """Private client enrolment state; never written to the results tree."""

    target_id: str
    helper_data: tuple[int, ...]
    codeword: tuple[int, ...]
    secret_hi: int
    secret_lo: int
    commitment: int
    helper_hash: int

    def public_values(self) -> dict[str, int]:
        return {
            "commitment": self.commitment,
            "helper_hash": self.helper_hash,
        }


@dataclass(frozen=True)
class FuzzyAuthentication:
    bits: tuple[int, ...]
    hamming_to_template: int
    received: tuple[int, ...]
    decode_status: str
    corrected_errors: int
    decoded_codeword: tuple[int, ...] | None
    received_weight: int
    reconstruction_pass: bool
    commitment: int | None
    helper_hash: int | None
    detail: str


def enroll(
    *,
    target_id: str,
    template_bits: tuple[int, ...],
    master_seed: int,
    seed_purpose: str,
) -> FuzzyEnrollment:
    """Create a code-offset helper and device secret for one test account."""
    if len(template_bits) != BCH_63_18_21.n:
        raise ValueError(
            f"template must contain {BCH_63_18_21.n} bits, got {len(template_bits)}"
        )
    key_rng = random.Random(
        f"{int(master_seed)}|enrollment-key|{seed_purpose}"
    )
    key_bits = tuple(key_rng.getrandbits(1) for _ in range(DOMAIN_KEY_BITS))
    codeword = BCH_63_18_21.encode(key_bits)
    helper_data = _xor_bits(tuple(template_bits), codeword)
    secret_rng = random.Random(
        f"{int(master_seed)}|device-secret|{seed_purpose}"
    )
    secret_hi = secret_rng.getrandbits(128)
    secret_lo = secret_rng.getrandbits(128)
    return FuzzyEnrollment(
        target_id=target_id,
        helper_data=helper_data,
        codeword=codeword,
        secret_hi=secret_hi,
        secret_lo=secret_lo,
        commitment=commitment(codeword, secret_hi, secret_lo),
        helper_hash=helper_hash(helper_data),
    )


def authenticate(
    *,
    bits: tuple[int, ...],
    enrollment: FuzzyEnrollment,
    template_bits: tuple[int, ...],
) -> FuzzyAuthentication:
    """Run bounded-distance decoding and verify the recovered codeword."""
    if len(bits) != BCH_63_18_21.n:
        raise ValueError(f"sample must contain {BCH_63_18_21.n} bits")
    received = _xor_bits(tuple(bits), enrollment.helper_data)
    decoded = BCH_63_18_21.decode(received)
    hamming_to_template = hamming_distance(tuple(bits), tuple(template_bits))
    received_weight = hamming_weight(received)
    if decoded.codeword is None:
        return FuzzyAuthentication(
            bits=tuple(bits),
            hamming_to_template=hamming_to_template,
            received=received,
            decode_status=decoded.status,
            corrected_errors=decoded.corrected_errors,
            decoded_codeword=None,
            received_weight=received_weight,
            reconstruction_pass=False,
            commitment=None,
            helper_hash=None,
            detail=f"BCH decode failed: {decoded.status}",
        )

    codeword = tuple(decoded.codeword)
    error_weight = hamming_distance(received, codeword)
    codeword_match = codeword == enrollment.codeword
    # The helper is unchanged by authentication, so its hash is already known.
    recovered_helper_hash = enrollment.helper_hash
    # Recomputing the commitment requires a Poseidon call. When the decoded
    # codeword is the enrolled codeword, the enrolled commitment is exactly the
    # value the proof will use, so avoid a redundant bridge process.
    if codeword_match:
        recovered_commitment = enrollment.commitment
    else:
        recovered_commitment = commitment(
            codeword, enrollment.secret_hi, enrollment.secret_lo
        )
    commitment_match = recovered_commitment == enrollment.commitment
    helper_match = recovered_helper_hash == enrollment.helper_hash
    distance_ok = error_weight <= T
    passed = codeword_match and commitment_match and helper_match and distance_ok
    if passed:
        detail = (
            f"BCH recovered the enrolled codeword with {error_weight} errors"
        )
    elif not codeword_match:
        detail = "decoded codeword differs from the enrolled codeword"
    elif not commitment_match:
        detail = "recovered commitment does not match enrolment"
    elif not helper_match:
        detail = "recovered helper hash does not match enrolment"
    else:
        detail = f"error weight {error_weight} exceeds t={T}"
    return FuzzyAuthentication(
        bits=tuple(bits),
        hamming_to_template=hamming_to_template,
        received=received,
        decode_status=decoded.status,
        corrected_errors=decoded.corrected_errors,
        decoded_codeword=codeword,
        received_weight=received_weight,
        reconstruction_pass=passed,
        commitment=recovered_commitment,
        helper_hash=recovered_helper_hash,
        detail=detail,
    )
