"""Frozen E7 commitment and context encoding.

The manuscript/guide specify a Poseidon commitment to the recovered codeword
and a device-held secret, plus a context tag over the authentication context.
No implementation existed in the repository, so E7 freezes the following
construction and records it in the report:

    C  = Poseidon(DOMAIN_COMMIT,  pack(c), s_hi, s_lo)
    Hp = Poseidon(DOMAIN_HELPER,  pack(P))
    T  = Poseidon(DOMAIN_CONTEXT, C, Hp, nonce, session, resource,
                  transcript_hi, transcript_lo, protocol_tag)

``c`` and ``P`` are 63-bit vectors packed with bit i at 2^i.  The device secret
is two 128-bit limbs.  The KEM transcript digest is SHA-256 split into two
128-bit limbs.  All domain tags are ASCII byte strings encoded as big-endian
field elements; they are not secret.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from qpriv_zta.crypto.poseidon import pack_bits, poseidon_batch

DOMAIN_COMMIT = int.from_bytes(b"QPZTA/v1/e7/commitment", "big")
DOMAIN_HELPER = int.from_bytes(b"QPZTA/v1/e7/helper-data", "big")
DOMAIN_CONTEXT = int.from_bytes(b"QPZTA/v1/e7/context", "big")
PROTOCOL_TAG = int.from_bytes(b"QPZTA-E7", "big")

SECRET_BITS = 128
CONTEXT_BITS = 128
TRANSCRIPT_BITS = 256


def _check_uint(value: int, bits: int, name: str) -> int:
    if not isinstance(value, int) or value < 0 or value >= (1 << bits):
        raise ValueError(f"{name} must be an unsigned {bits}-bit integer")
    return value


@dataclass(frozen=True)
class EnrollmentHashes:
    """Public hash values derived from one enrolment/codeword witness."""

    commitment: int
    helper_hash: int
    nonce: int
    session_id: int
    resource_id: int
    transcript_hi: int
    transcript_lo: int
    protocol_tag: int
    context_tag: int

    def public_signals(self) -> list[int]:
        """Return the public signal vector in the circuit's declaration order."""
        return [
            self.commitment,
            self.helper_hash,
            self.nonce,
            self.session_id,
            self.resource_id,
            self.transcript_hi,
            self.transcript_lo,
            self.protocol_tag,
            self.context_tag,
        ]


def commitment(codeword_bits: Sequence[int], secret_hi: int, secret_lo: int) -> int:
    """Compute C = Poseidon(DOMAIN_COMMIT, pack(c), s_hi, s_lo)."""
    _check_uint(secret_hi, SECRET_BITS, "secret_hi")
    _check_uint(secret_lo, SECRET_BITS, "secret_lo")
    return poseidon_batch(
        {
            "commitment": [
                DOMAIN_COMMIT,
                pack_bits(codeword_bits),
                secret_hi,
                secret_lo,
            ]
        }
    )["commitment"]


def helper_hash(helper_bits: Sequence[int]) -> int:
    """Compute Hp = Poseidon(DOMAIN_HELPER, pack(P))."""
    return poseidon_batch(
        {"helper_hash": [DOMAIN_HELPER, pack_bits(helper_bits)]}
    )["helper_hash"]


def context_tag(
    *,
    commitment_value: int,
    helper_hash_value: int,
    nonce: int,
    session_id: int,
    resource_id: int,
    transcript_hi: int,
    transcript_lo: int,
    protocol_tag: int = PROTOCOL_TAG,
) -> int:
    """Compute the domain-separated context tag."""
    for value, bits, name in (
        (nonce, CONTEXT_BITS, "nonce"),
        (session_id, CONTEXT_BITS, "session_id"),
        (resource_id, CONTEXT_BITS, "resource_id"),
        (transcript_hi, CONTEXT_BITS, "transcript_hi"),
        (transcript_lo, CONTEXT_BITS, "transcript_lo"),
        (protocol_tag, 64, "protocol_tag"),
    ):
        _check_uint(value, bits, name)
    return poseidon_batch(
        {
            "context_tag": [
                DOMAIN_CONTEXT,
                commitment_value,
                helper_hash_value,
                nonce,
                session_id,
                resource_id,
                transcript_hi,
                transcript_lo,
                protocol_tag,
            ]
        }
    )["context_tag"]


def enrollment_hashes(
    *,
    codeword_bits: Sequence[int],
    helper_bits: Sequence[int],
    secret_hi: int,
    secret_lo: int,
    nonce: int,
    session_id: int,
    resource_id: int,
    transcript_hi: int,
    transcript_lo: int,
    protocol_tag: int = PROTOCOL_TAG,
) -> EnrollmentHashes:
    """Compute all public hashes for one vector in two Poseidon batches."""
    _check_uint(secret_hi, SECRET_BITS, "secret_hi")
    _check_uint(secret_lo, SECRET_BITS, "secret_lo")
    first = poseidon_batch(
        {
            "commitment": [
                DOMAIN_COMMIT,
                pack_bits(codeword_bits),
                secret_hi,
                secret_lo,
            ],
            "helper_hash": [DOMAIN_HELPER, pack_bits(helper_bits)],
        }
    )
    for value, bits, name in (
        (nonce, CONTEXT_BITS, "nonce"),
        (session_id, CONTEXT_BITS, "session_id"),
        (resource_id, CONTEXT_BITS, "resource_id"),
        (transcript_hi, CONTEXT_BITS, "transcript_hi"),
        (transcript_lo, CONTEXT_BITS, "transcript_lo"),
        (protocol_tag, 64, "protocol_tag"),
    ):
        _check_uint(value, bits, name)
    tag = poseidon_batch(
        {
            "context_tag": [
                DOMAIN_CONTEXT,
                first["commitment"],
                first["helper_hash"],
                nonce,
                session_id,
                resource_id,
                transcript_hi,
                transcript_lo,
                protocol_tag,
            ]
        }
    )["context_tag"]
    return EnrollmentHashes(
        commitment=first["commitment"],
        helper_hash=first["helper_hash"],
        nonce=nonce,
        session_id=session_id,
        resource_id=resource_id,
        transcript_hi=transcript_hi,
        transcript_lo=transcript_lo,
        protocol_tag=protocol_tag,
        context_tag=tag,
    )
