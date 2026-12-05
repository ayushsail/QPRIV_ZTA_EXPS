"""Deterministic E7 test-vector generation.

The vectors are synthetic and deterministic so that the benchmark is
reproducible.  They are not real biometric or device-secret material.  Private
witness JSON is written only under the ignored ``artifacts/e7/private`` tree;
the result CSVs and report contain only public values and non-secret metadata.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from typing import Any, Sequence

from qpriv_zta.crypto.bch import BCH_63_18_21, BCHCode, hamming_distance, hamming_weight
from qpriv_zta.crypto.commitment import (
    PROTOCOL_TAG,
    EnrollmentHashes,
    enrollment_hashes,
)
from qpriv_zta.crypto.poseidon import split_256

KEM_TRANSCRIPT_DOMAIN = b"QPZTA/v1/e7/kem-transcript\x00"
KEM_ALGORITHM = b"ML-KEM-768"


@dataclass(frozen=True)
class VectorCase:
    """One test vector, including its private witness and public values."""

    case_id: str
    description: str
    expected_valid: bool
    public: EnrollmentHashes
    witness: dict[str, Any]
    metadata: dict[str, Any]

    def public_json(self) -> list[str]:
        return [str(value) for value in self.public.public_signals()]

    def public_dict(self) -> dict[str, str]:
        names = [
            "commitment",
            "helper_hash",
            "nonce",
            "session_id",
            "resource_id",
            "transcript_hi",
            "transcript_lo",
            "protocol_tag",
            "context_tag",
        ]
        return {name: str(value) for name, value in zip(names, self.public.public_signals())}


def _xor(left: Sequence[int], right: Sequence[int]) -> list[int]:
    if len(left) != len(right):
        raise ValueError("bit vectors must have equal length")
    return [int(a) ^ int(b) for a, b in zip(left, right)]


def _flip_positions(bits: Sequence[int], positions: Sequence[int]) -> list[int]:
    result = [int(bit) for bit in bits]
    for position in positions:
        result[position] ^= 1
    return result


def _random_bits(rng: random.Random, length: int) -> list[int]:
    return [rng.randrange(2) for _ in range(length)]


def _random_uint(rng: random.Random, bits: int) -> int:
    return rng.getrandbits(bits)


def _transcript_digest(case_index: int) -> tuple[int, int, str]:
    payload = (
        KEM_TRANSCRIPT_DOMAIN
        + KEM_ALGORITHM
        + b"\x00"
        + f"E7-synthetic-transcript-{case_index}".encode("ascii")
    )
    digest = hashlib.sha256(payload).digest()
    high, low = split_256(int.from_bytes(digest, "big"))
    return high, low, digest.hex()


def _base_witness(
    *,
    w_prime: Sequence[int],
    helper_data: Sequence[int],
    codeword: Sequence[int],
    secret_hi: int,
    secret_lo: int,
) -> dict[str, Any]:
    return {
        "w_prime": [int(bit) for bit in w_prime],
        "helper_data": [int(bit) for bit in helper_data],
        "codeword": [int(bit) for bit in codeword],
        "secret_hi": str(secret_hi),
        "secret_lo": str(secret_lo),
    }


def _public_witness(
    public: EnrollmentHashes,
    private_witness: dict[str, Any],
) -> dict[str, Any]:
    witness = public_witness_base(public)
    witness.update(private_witness)
    return witness


def public_witness_base(public: EnrollmentHashes) -> dict[str, Any]:
    """Return the public portion of a Circom input JSON object."""
    return {
        "commitment": str(public.commitment),
        "helper_hash": str(public.helper_hash),
        "nonce": str(public.nonce),
        "session_id": str(public.session_id),
        "resource_id": str(public.resource_id),
        "transcript_hi": str(public.transcript_hi),
        "transcript_lo": str(public.transcript_lo),
        "protocol_tag": str(public.protocol_tag),
        "context_tag": str(public.context_tag),
    }


def _hashes_for(
    *,
    codeword: Sequence[int],
    helper_data: Sequence[int],
    secret_hi: int,
    secret_lo: int,
    nonce: int,
    session_id: int,
    resource_id: int,
    transcript_hi: int,
    transcript_lo: int,
) -> EnrollmentHashes:
    return enrollment_hashes(
        codeword_bits=codeword,
        helper_bits=helper_data,
        secret_hi=secret_hi,
        secret_lo=secret_lo,
        nonce=nonce,
        session_id=session_id,
        resource_id=resource_id,
        transcript_hi=transcript_hi,
        transcript_lo=transcript_lo,
        protocol_tag=PROTOCOL_TAG,
    )


def _decode_metadata(
    code: BCHCode,
    *,
    w_prime: Sequence[int],
    helper_data: Sequence[int],
    expected_codeword: Sequence[int],
) -> dict[str, Any]:
    received = _xor(w_prime, helper_data)
    decoded = code.decode(received)
    recovered = decoded.codeword == tuple(expected_codeword)
    return {
        "decoder_status": decoded.status,
        "decoder_recovered_expected_codeword": recovered,
        "decoder_corrected_errors": decoded.corrected_errors,
        "received_weight": hamming_weight(received),
    }


def generate_vectors(
    *,
    seed: int = 20261204,
    code: BCHCode = BCH_63_18_21,
) -> list[VectorCase]:
    """Generate the complete E7 positive/negative vector set."""
    rng = random.Random(seed)

    enrolled_word = _random_bits(rng, code.n)
    message = _random_bits(rng, code.k)
    codeword = list(code.encode(message))
    helper_data = _xor(enrolled_word, codeword)
    secret_hi = _random_uint(rng, 128)
    secret_lo = _random_uint(rng, 128)
    base_nonce = _random_uint(rng, 128)
    base_session = _random_uint(rng, 128)
    base_resource = _random_uint(rng, 128)
    base_transcript_hi, base_transcript_lo, base_transcript_hex = _transcript_digest(0)

    if not code.is_codeword(codeword):
        raise AssertionError("generated codeword is not valid")
    if hamming_distance(_xor(enrolled_word, helper_data), codeword) != 0:
        raise AssertionError("helper-data relation is inconsistent")

    cases: list[VectorCase] = []

    def add_case(
        *,
        case_id: str,
        description: str,
        expected_valid: bool,
        public: EnrollmentHashes,
        private_witness: dict[str, Any],
        metadata: dict[str, Any],
    ) -> None:
        cases.append(
            VectorCase(
                case_id=case_id,
                description=description,
                expected_valid=expected_valid,
                public=public,
                witness=_public_witness(public, private_witness),
                metadata=metadata,
            )
        )

    # 1. Valid enrolled word, zero error vector.
    public = _hashes_for(
        codeword=codeword,
        helper_data=helper_data,
        secret_hi=secret_hi,
        secret_lo=secret_lo,
        nonce=base_nonce,
        session_id=base_session,
        resource_id=base_resource,
        transcript_hi=base_transcript_hi,
        transcript_lo=base_transcript_lo,
    )
    add_case(
        case_id="valid_enrolled",
        description="valid enrolled word with zero reconstruction error",
        expected_valid=True,
        public=public,
        private_witness=_base_witness(
            w_prime=enrolled_word,
            helper_data=helper_data,
            codeword=codeword,
            secret_hi=secret_hi,
            secret_lo=secret_lo,
        ),
        metadata={
            "error_weight": 0,
            "codeword_valid": True,
            "helper_corrupted": False,
            "secret_correct": True,
            "transcript_sha256": base_transcript_hex,
            **_decode_metadata(
                code,
                w_prime=enrolled_word,
                helper_data=helper_data,
                expected_codeword=codeword,
            ),
        },
    )

    # 2. Fresh word exactly at the correction radius.
    error_positions = rng.sample(range(code.n), code.t)
    fresh_word = _flip_positions(enrolled_word, error_positions)
    fresh_nonce = _random_uint(rng, 128)
    fresh_session = _random_uint(rng, 128)
    fresh_resource = _random_uint(rng, 128)
    fresh_transcript_hi, fresh_transcript_lo, fresh_transcript_hex = _transcript_digest(1)
    public = _hashes_for(
        codeword=codeword,
        helper_data=helper_data,
        secret_hi=secret_hi,
        secret_lo=secret_lo,
        nonce=fresh_nonce,
        session_id=fresh_session,
        resource_id=fresh_resource,
        transcript_hi=fresh_transcript_hi,
        transcript_lo=fresh_transcript_lo,
    )
    add_case(
        case_id="valid_fresh_within_radius",
        description=f"fresh word with exactly t={code.t} bit errors",
        expected_valid=True,
        public=public,
        private_witness=_base_witness(
            w_prime=fresh_word,
            helper_data=helper_data,
            codeword=codeword,
            secret_hi=secret_hi,
            secret_lo=secret_lo,
        ),
        metadata={
            "error_weight": code.t,
            "error_positions": error_positions,
            "codeword_valid": True,
            "helper_corrupted": False,
            "secret_correct": True,
            "transcript_sha256": fresh_transcript_hex,
            **_decode_metadata(
                code,
                w_prime=fresh_word,
                helper_data=helper_data,
                expected_codeword=codeword,
            ),
        },
    )

    # 3. Fresh word one bit beyond the correction radius.
    outside_positions = rng.sample(range(code.n), code.t + 1)
    outside_word = _flip_positions(enrolled_word, outside_positions)
    outside_nonce = _random_uint(rng, 128)
    outside_session = _random_uint(rng, 128)
    outside_resource = _random_uint(rng, 128)
    outside_transcript_hi, outside_transcript_lo, outside_transcript_hex = (
        _transcript_digest(2)
    )
    public = _hashes_for(
        codeword=codeword,
        helper_data=helper_data,
        secret_hi=secret_hi,
        secret_lo=secret_lo,
        nonce=outside_nonce,
        session_id=outside_session,
        resource_id=outside_resource,
        transcript_hi=outside_transcript_hi,
        transcript_lo=outside_transcript_lo,
    )
    add_case(
        case_id="invalid_outside_radius",
        description=f"fresh word with t+1={code.t + 1} bit errors",
        expected_valid=False,
        public=public,
        private_witness=_base_witness(
            w_prime=outside_word,
            helper_data=helper_data,
            codeword=codeword,
            secret_hi=secret_hi,
            secret_lo=secret_lo,
        ),
        metadata={
            "error_weight": code.t + 1,
            "error_positions": outside_positions,
            "codeword_valid": True,
            "helper_corrupted": False,
            "secret_correct": True,
            "transcript_sha256": outside_transcript_hex,
            **_decode_metadata(
                code,
                w_prime=outside_word,
                helper_data=helper_data,
                expected_codeword=codeword,
            ),
        },
    )

    # 4. Invalid codeword.  Recompute the commitment/helper/context so that the
    # only intentionally broken relation is H*c = 0.
    bad_codeword = codeword[:]
    bad_codeword[0] ^= 1
    if code.is_codeword(bad_codeword):
        raise AssertionError("flipped codeword unexpectedly remained valid")
    bad_helper = _xor(enrolled_word, bad_codeword)
    bad_nonce = _random_uint(rng, 128)
    bad_session = _random_uint(rng, 128)
    bad_resource = _random_uint(rng, 128)
    bad_transcript_hi, bad_transcript_lo, bad_transcript_hex = _transcript_digest(3)
    public = _hashes_for(
        codeword=bad_codeword,
        helper_data=bad_helper,
        secret_hi=secret_hi,
        secret_lo=secret_lo,
        nonce=bad_nonce,
        session_id=bad_session,
        resource_id=bad_resource,
        transcript_hi=bad_transcript_hi,
        transcript_lo=bad_transcript_lo,
    )
    add_case(
        case_id="invalid_codeword",
        description="self-consistent witness containing a non-codeword c",
        expected_valid=False,
        public=public,
        private_witness=_base_witness(
            w_prime=enrolled_word,
            helper_data=bad_helper,
            codeword=bad_codeword,
            secret_hi=secret_hi,
            secret_lo=secret_lo,
        ),
        metadata={
            "error_weight": 0,
            "codeword_valid": False,
            "helper_corrupted": False,
            "secret_correct": True,
            "transcript_sha256": bad_transcript_hex,
            **_decode_metadata(
                code,
                w_prime=enrolled_word,
                helper_data=bad_helper,
                expected_codeword=bad_codeword,
            ),
        },
    )

    # 5. Wrong device secret.  Public commitment remains the correct one.
    wrong_secret_hi = secret_hi ^ 1
    wrong_nonce = _random_uint(rng, 128)
    wrong_session = _random_uint(rng, 128)
    wrong_resource = _random_uint(rng, 128)
    wrong_transcript_hi, wrong_transcript_lo, wrong_transcript_hex = _transcript_digest(4)
    public = _hashes_for(
        codeword=codeword,
        helper_data=helper_data,
        secret_hi=secret_hi,
        secret_lo=secret_lo,
        nonce=wrong_nonce,
        session_id=wrong_session,
        resource_id=wrong_resource,
        transcript_hi=wrong_transcript_hi,
        transcript_lo=wrong_transcript_lo,
    )
    add_case(
        case_id="invalid_wrong_device_secret",
        description="correct codeword/helper data but a wrong device-secret limb",
        expected_valid=False,
        public=public,
        private_witness=_base_witness(
            w_prime=enrolled_word,
            helper_data=helper_data,
            codeword=codeword,
            secret_hi=wrong_secret_hi,
            secret_lo=secret_lo,
        ),
        metadata={
            "error_weight": 0,
            "codeword_valid": True,
            "helper_corrupted": False,
            "secret_correct": False,
            "transcript_sha256": wrong_transcript_hex,
            **_decode_metadata(
                code,
                w_prime=enrolled_word,
                helper_data=helper_data,
                expected_codeword=codeword,
            ),
        },
    )

    # 6. Corrupted helper data, with the stored helper hash left unchanged.
    corrupted_helper = helper_data[:]
    corrupted_helper[0] ^= 1
    corrupt_nonce = _random_uint(rng, 128)
    corrupt_session = _random_uint(rng, 128)
    corrupt_resource = _random_uint(rng, 128)
    corrupt_transcript_hi, corrupt_transcript_lo, corrupt_transcript_hex = (
        _transcript_digest(5)
    )
    public = _hashes_for(
        codeword=codeword,
        helper_data=helper_data,
        secret_hi=secret_hi,
        secret_lo=secret_lo,
        nonce=corrupt_nonce,
        session_id=corrupt_session,
        resource_id=corrupt_resource,
        transcript_hi=corrupt_transcript_hi,
        transcript_lo=corrupt_transcript_lo,
    )
    add_case(
        case_id="invalid_corrupted_helper_data",
        description="one helper-data bit flipped while the stored helper hash is unchanged",
        expected_valid=False,
        public=public,
        private_witness=_base_witness(
            w_prime=enrolled_word,
            helper_data=corrupted_helper,
            codeword=codeword,
            secret_hi=secret_hi,
            secret_lo=secret_lo,
        ),
        metadata={
            "error_weight": 1,
            "codeword_valid": True,
            "helper_corrupted": True,
            "secret_correct": True,
            "transcript_sha256": corrupt_transcript_hex,
            **_decode_metadata(
                code,
                w_prime=enrolled_word,
                helper_data=corrupted_helper,
                expected_codeword=codeword,
            ),
        },
    )

    # 7-10. Modified context fields in the witness while the old context tag is
    # retained.  These exercise the circuit constraints directly; the separate
    # public-input tamper tests exercise Groth16 verification.
    context_cases = [
        ("invalid_modified_nonce", "nonce", "nonce"),
        ("invalid_modified_session", "session_id", "session"),
        ("invalid_modified_resource", "resource_id", "resource"),
        ("invalid_modified_transcript", "transcript_hi", "KEM transcript digest"),
    ]
    for offset, (case_id, field, label) in enumerate(context_cases, start=6):
        modified_nonce = base_nonce
        modified_session = base_session
        modified_resource = base_resource
        modified_transcript_hi = base_transcript_hi
        modified_transcript_lo = base_transcript_lo
        if field == "nonce":
            modified_nonce ^= 1
        elif field == "session_id":
            modified_session ^= 1
        elif field == "resource_id":
            modified_resource ^= 1
        elif field == "transcript_hi":
            modified_transcript_hi ^= 1
        public = _hashes_for(
            codeword=codeword,
            helper_data=helper_data,
            secret_hi=secret_hi,
            secret_lo=secret_lo,
            nonce=modified_nonce,
            session_id=modified_session,
            resource_id=modified_resource,
            transcript_hi=modified_transcript_hi,
            transcript_lo=modified_transcript_lo,
        )
        # Deliberately keep the original context tag so the witness is invalid.
        tampered_public = EnrollmentHashes(
            commitment=public.commitment,
            helper_hash=public.helper_hash,
            nonce=public.nonce,
            session_id=public.session_id,
            resource_id=public.resource_id,
            transcript_hi=public.transcript_hi,
            transcript_lo=public.transcript_lo,
            protocol_tag=public.protocol_tag,
            context_tag=_hashes_for(
                codeword=codeword,
                helper_data=helper_data,
                secret_hi=secret_hi,
                secret_lo=secret_lo,
                nonce=base_nonce,
                session_id=base_session,
                resource_id=base_resource,
                transcript_hi=base_transcript_hi,
                transcript_lo=base_transcript_lo,
            ).context_tag,
        )
        add_case(
            case_id=case_id,
            description=f"modified {label} with the original context tag retained",
            expected_valid=False,
            public=tampered_public,
            private_witness=_base_witness(
                w_prime=enrolled_word,
                helper_data=helper_data,
                codeword=codeword,
                secret_hi=secret_hi,
                secret_lo=secret_lo,
            ),
            metadata={
                "error_weight": 0,
                "codeword_valid": True,
                "helper_corrupted": False,
                "secret_correct": True,
                "modified_field": field,
                "transcript_sha256": base_transcript_hex,
                **_decode_metadata(
                    code,
                    w_prime=enrolled_word,
                    helper_data=helper_data,
                    expected_codeword=codeword,
                ),
            },
        )

    return cases


def public_tamper_cases(
    *,
    base_case: VectorCase,
    rng_seed: int = 20261205,
) -> list[tuple[str, str, list[str], str]]:
    """Return one-public-signal-at-a-time tamper cases for verification.

    Each tuple is ``(case_id, field_name, tampered_public_json, description)``.
    The proof is generated from ``base_case`` and must not verify against the
    tampered public signal vector.
    """
    names = [
        "commitment",
        "helper_hash",
        "nonce",
        "session_id",
        "resource_id",
        "transcript_hi",
        "transcript_lo",
        "protocol_tag",
        "context_tag",
    ]
    base = base_case.public_json()
    rng = random.Random(rng_seed)
    cases: list[tuple[str, str, list[str], str]] = []
    for index, name in enumerate(names):
        tampered = base[:]
        value = int(tampered[index])
        if name == "protocol_tag":
            value ^= 1
        elif name == "context_tag":
            value ^= 1
        else:
            value ^= 1 << rng.randrange(128)
        tampered[index] = str(value)
        cases.append(
            (
                f"tampered_public_{name}",
                name,
                tampered,
                f"valid proof verified against a modified {name} public input",
            )
        )
    return cases
