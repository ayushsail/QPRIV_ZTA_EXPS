"""Reference commitment used only by E4.

Important scope note
--------------------
The QPriv-ZTA repository inspected for E4 contains **no commitment
implementation** (no Poseidon, no ``C = Poseidon(c || s)``, no equivalent).
The E4 experiment therefore cannot claim to evaluate the paper's final
commitment.  To keep the attacker scenarios concrete without silently
substituting a different protocol, this module implements a clearly labelled
*reference* commitment:

    C = SHA-256( domain_separator || len(c) || c_bytes || len(s) || s_bytes )

It is domain-separated, collision-resistant under the standard SHA-256
assumption, and hiding only when the device secret ``s`` has sufficient
entropy.  E4 uses it to measure two structural questions:

1. Can a database-only attacker verify a candidate codeword against ``C``
   without the device secret ``s``?  (No, unless ``s`` is guessed.)
2. If a separate device-secret compromise gives the attacker ``s``, does
   ``C`` turn the helper-data coset ambiguity into exact recovery?  (Yes,
   up to hash collisions.)

The measured answers transfer to any domain-separated collision-resistant
commitment with the same interface.  They are **not** a claim about Poseidon,
a zk-SNARK commitment, or the final QPriv-ZTA construction.

No codeword, device secret or commitment value is exported by E4.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

import numpy as np

COMMITMENT_CONSTRUCTION = "sha256_reference_e4"
DOMAIN_SEPARATOR = b"QPriv-ZTA-E4-reference-commitment-v1"


def _binary_bytes(values: np.ndarray, name: str) -> bytes:
    array = np.asarray(values)
    if array.ndim != 1:
        raise ValueError(f"{name} must be one-dimensional")
    if array.size == 0:
        raise ValueError(f"{name} must not be empty")
    if not np.isin(array, (0, 1)).all():
        raise ValueError(f"{name} must contain only 0/1 values")
    # Big-endian packing is used so the byte representation is explicit and
    # independent of the host.  A 31-bit word is padded to 32 bits.
    return np.packbits(array.astype(np.uint8), bitorder="big").tobytes()


def _secret_bytes(values: np.ndarray | bytes, name: str = "device_secret") -> bytes:
    if isinstance(values, (bytes, bytearray)):
        data = bytes(values)
    else:
        array = np.asarray(values)
        if array.ndim != 1:
            raise ValueError(f"{name} must be one-dimensional")
        if array.size == 0:
            raise ValueError(f"{name} must not be empty")
        if not np.issubdtype(array.dtype, np.integer):
            raise ValueError(f"{name} must be an integer byte array")
        if array.min() < 0 or array.max() > 255:
            raise ValueError(f"{name} must contain byte values in [0, 255]")
        data = array.astype(np.uint8).tobytes()
    if not data:
        raise ValueError(f"{name} must not be empty")
    return data


def reference_commitment(
    codeword: np.ndarray,
    device_secret: np.ndarray | bytes,
    *,
    domain_separator: bytes = DOMAIN_SEPARATOR,
) -> str:
    """Return the reference commitment as a lowercase hex digest.

    The length prefixes make the encoding unambiguous for arbitrary byte
    strings.  The function does not store or return the inputs.
    """
    codeword_bytes = _binary_bytes(codeword, "codeword")
    secret = _secret_bytes(device_secret)
    if not domain_separator:
        raise ValueError("domain_separator must not be empty")
    digest = hashlib.sha256()
    digest.update(len(domain_separator).to_bytes(2, "big"))
    digest.update(domain_separator)
    digest.update(len(codeword_bytes).to_bytes(2, "big"))
    digest.update(codeword_bytes)
    digest.update(len(secret).to_bytes(2, "big"))
    digest.update(secret)
    return digest.hexdigest()


def commitment_matches(
    candidate: str,
    codeword: np.ndarray,
    device_secret: np.ndarray | bytes,
    *,
    domain_separator: bytes = DOMAIN_SEPARATOR,
) -> bool:
    """Constant-time-ish comparison of a candidate commitment hex string."""
    if not isinstance(candidate, str) or len(candidate) != 64:
        raise ValueError("candidate commitment must be a 64-character hex string")
    expected = reference_commitment(
        codeword, device_secret, domain_separator=domain_separator
    )
    return hmac.compare_digest(candidate.lower(), expected)


def commitment_metadata() -> dict[str, Any]:
    """JSON-serialisable description for the E4 summary/report."""
    return {
        "construction": COMMITMENT_CONSTRUCTION,
        "formula": "SHA-256(domain || len(c) || c_bytes || len(s) || s_bytes)",
        "domain_separator": DOMAIN_SEPARATOR.decode("ascii"),
        "hash": "SHA-256",
        "status": (
            "REFERENCE construction added for E4 only. The repository did not "
            "contain the paper's Poseidon/final commitment; results describe "
            "the verification structure of a hiding, binding commitment, not "
            "Poseidon itself."
        ),
        "secret_exported": False,
        "codeword_exported": False,
        "commitment_value_exported": False,
    }


__all__ = [
    "COMMITMENT_CONSTRUCTION",
    "DOMAIN_SEPARATOR",
    "commitment_matches",
    "commitment_metadata",
    "reference_commitment",
]
