"""Thin, validated wrappers around the FIPS 203 / FIPS 204 primitives.

The experiment uses the native ML-KEM-768 and ML-DSA-65 implementations shipped
with ``cryptography`` (backed by OpenSSL). No post-quantum primitive is
implemented in this project.

API conventions used by this module:

* ``encapsulate()`` returns an :class:`EncapsulationResult` with named fields
  ``ciphertext`` and ``shared_secret``. The underlying ``cryptography`` API
  returns ``(shared_secret, ciphertext)``; the named result removes the risk of
  unpacking those two byte strings in the wrong order.
* ``verify_signature()`` returns ``False`` for any malformed or invalid input
  instead of raising, so callers are expected to fail closed explicitly.
* Private key objects are never exposed through ``repr()``.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEM_ALGORITHM = "ML-KEM-768"
SIG_ALGORITHM = "ML-DSA-65"

# Sizes fixed by the selected parameter sets, as exposed by the installed
# backend (verified at runtime by the smoke tests).
KEM_PUBLIC_KEY_BYTES = 1184
KEM_SECRET_KEY_SEED_BYTES = 64  # serialized private form used by cryptography
KEM_CIPHERTEXT_BYTES = 1088
SHARED_SECRET_BYTES = 32

SIG_PUBLIC_KEY_BYTES = 1952
SIG_SECRET_KEY_SEED_BYTES = 32  # serialized private form used by cryptography
SIGNATURE_BYTES = 3309

HASH_BYTES = 32


class CryptoError(ValueError):
    """Raised when a cryptographic input is structurally invalid."""


class KemKeyPair:
    """An ML-KEM-768 key pair. The private object is not part of ``repr``."""

    __slots__ = ("_private_key", "public_key")

    algorithm = KEM_ALGORITHM

    def __init__(self, private_key: mlkem.MLKEM768PrivateKey) -> None:
        self._private_key = private_key
        self.public_key = private_key.public_key().public_bytes_raw()

    def __repr__(self) -> str:
        return (
            f"KemKeyPair(algorithm={self.algorithm!r}, "
            f"public_key=<{len(self.public_key)} bytes>)"
        )


class SigKeyPair:
    """An ML-DSA-65 key pair. The private object is not part of ``repr``."""

    __slots__ = ("_private_key", "public_key")

    algorithm = SIG_ALGORITHM

    def __init__(self, private_key: mldsa.MLDSA65PrivateKey) -> None:
        self._private_key = private_key
        self.public_key = private_key.public_key().public_bytes_raw()

    def __repr__(self) -> str:
        return (
            f"SigKeyPair(algorithm={self.algorithm!r}, "
            f"public_key=<{len(self.public_key)} bytes>)"
        )


@dataclass(frozen=True)
class EncapsulationResult:
    """Result of ML-KEM encapsulation.

    ``shared_secret`` is excluded from ``repr`` to keep secrets out of logs.
    """

    ciphertext: bytes
    shared_secret: bytes = field(repr=False)

    def __repr__(self) -> str:
        return (
            f"EncapsulationResult(ciphertext=<{len(self.ciphertext)} bytes>, "
            "shared_secret=<redacted>)"
        )


def _require_bytes(value: object, what: str) -> bytes:
    if not isinstance(value, bytes):
        raise CryptoError(f"{what} must be bytes, got {type(value).__name__}")
    return value


def _require_exact_length(value: bytes, length: int, what: str) -> bytes:
    if len(value) != length:
        raise CryptoError(
            f"{what} must be {length} bytes, got {len(value)}"
        )
    return value


def _validate_context(context: bytes | None) -> bytes | None:
    if context is None:
        return None
    _require_bytes(context, "ML-DSA context")
    if len(context) > 255:
        raise CryptoError("ML-DSA context must be at most 255 bytes")
    return context


def generate_kem_keypair(seed: bytes | None = None) -> KemKeyPair:
    """Generate an ML-KEM-768 key pair.

    ``seed`` is a test-only, 64-byte FIPS 203 seed (d || z). Passing a seed
    makes key generation reproducible; production code must not use fixed
    seeds.
    """

    if seed is None:
        private_key = mlkem.MLKEM768PrivateKey.generate()
    else:
        _require_bytes(seed, "ML-KEM seed")
        _require_exact_length(seed, KEM_SECRET_KEY_SEED_BYTES, "ML-KEM seed")
        try:
            private_key = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
        except ValueError as exc:
            raise CryptoError("invalid ML-KEM seed") from exc
    return KemKeyPair(private_key)


def generate_sig_keypair(seed: bytes | None = None) -> SigKeyPair:
    """Generate an ML-DSA-65 key pair.

    ``seed`` is a test-only, 32-byte FIPS 204 seed. Passing a seed makes key
    generation reproducible; production code must not use fixed seeds.
    """

    if seed is None:
        private_key = mldsa.MLDSA65PrivateKey.generate()
    else:
        _require_bytes(seed, "ML-DSA seed")
        _require_exact_length(seed, SIG_SECRET_KEY_SEED_BYTES, "ML-DSA seed")
        try:
            private_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
        except ValueError as exc:
            raise CryptoError("invalid ML-DSA seed") from exc
    return SigKeyPair(private_key)


def parse_kem_public_key(public_key: bytes) -> mlkem.MLKEM768PublicKey:
    _require_bytes(public_key, "ML-KEM public key")
    _require_exact_length(
        public_key, KEM_PUBLIC_KEY_BYTES, "ML-KEM public key"
    )
    try:
        return mlkem.MLKEM768PublicKey.from_public_bytes(public_key)
    except ValueError as exc:
        raise CryptoError("invalid ML-KEM public key encoding") from exc


def parse_sig_public_key(public_key: bytes) -> mldsa.MLDSA65PublicKey:
    _require_bytes(public_key, "ML-DSA public key")
    _require_exact_length(
        public_key, SIG_PUBLIC_KEY_BYTES, "ML-DSA public key"
    )
    try:
        return mldsa.MLDSA65PublicKey.from_public_bytes(public_key)
    except ValueError as exc:
        raise CryptoError("invalid ML-DSA public key encoding") from exc


def encapsulate(public_key: bytes) -> EncapsulationResult:
    """Encapsulate to a validated ML-KEM-768 public key."""

    parsed = parse_kem_public_key(public_key)
    shared_secret, ciphertext = parsed.encapsulate()
    _require_exact_length(
        ciphertext, KEM_CIPHERTEXT_BYTES, "ML-KEM ciphertext"
    )
    _require_exact_length(
        shared_secret, SHARED_SECRET_BYTES, "ML-KEM shared secret"
    )
    return EncapsulationResult(
        ciphertext=ciphertext, shared_secret=shared_secret
    )


def decapsulate(keypair: KemKeyPair, ciphertext: bytes) -> bytes:
    """Decapsulate an ML-KEM-768 ciphertext with the matching key pair."""

    if not isinstance(keypair, KemKeyPair):
        raise TypeError("keypair must be a KemKeyPair")
    _require_bytes(ciphertext, "ML-KEM ciphertext")
    _require_exact_length(
        ciphertext, KEM_CIPHERTEXT_BYTES, "ML-KEM ciphertext"
    )
    try:
        shared_secret = keypair._private_key.decapsulate(ciphertext)
    except ValueError as exc:
        raise CryptoError("ML-KEM decapsulation failed") from exc
    _require_exact_length(
        shared_secret, SHARED_SECRET_BYTES, "ML-KEM shared secret"
    )
    return shared_secret


def sign(
    keypair: SigKeyPair,
    message: bytes,
    context: bytes | None = None,
) -> bytes:
    """Sign ``message`` with ML-DSA-65.

    ``context`` is the FIPS 204 domain-separation context. It must be at most
    255 bytes.
    """

    if not isinstance(keypair, SigKeyPair):
        raise TypeError("keypair must be a SigKeyPair")
    _require_bytes(message, "message")
    context = _validate_context(context)
    signature = keypair._private_key.sign(message, context)
    return _require_exact_length(
        signature, SIGNATURE_BYTES, "ML-DSA signature"
    )


def verify_signature(
    public_key: bytes,
    signature: bytes,
    message: bytes,
    context: bytes | None = None,
) -> bool:
    """Verify an ML-DSA-65 signature.

    Returns ``False`` for invalid signatures and for any structurally invalid
    input, including an invalid context. It never raises for malformed keys,
    signatures, messages or contexts.
    """

    if not isinstance(public_key, bytes):
        return False
    if not isinstance(signature, bytes):
        return False
    if not isinstance(message, bytes):
        return False
    if context is not None:
        if not isinstance(context, bytes) or len(context) > 255:
            return False
    if len(public_key) != SIG_PUBLIC_KEY_BYTES:
        return False
    if len(signature) != SIGNATURE_BYTES:
        return False
    try:
        verifier = mldsa.MLDSA65PublicKey.from_public_bytes(public_key)
    except ValueError:
        return False
    try:
        verifier.verify(signature, message, context)
    except (InvalidSignature, ValueError):
        return False
    return True


def kem_key_id(public_key: bytes) -> bytes:
    """SHA-256 identifier of an ML-KEM public key."""

    _require_bytes(public_key, "ML-KEM public key")
    _require_exact_length(
        public_key, KEM_PUBLIC_KEY_BYTES, "ML-KEM public key"
    )
    return hashlib.sha256(public_key).digest()


def signature_key_id(public_key: bytes) -> bytes:
    """SHA-256 identifier of an ML-DSA public key."""

    _require_bytes(public_key, "ML-DSA public key")
    _require_exact_length(
        public_key, SIG_PUBLIC_KEY_BYTES, "ML-DSA public key"
    )
    return hashlib.sha256(public_key).digest()


def sha256(data: bytes) -> bytes:
    """SHA-256 digest."""

    _require_bytes(data, "data")
    return hashlib.sha256(data).digest()


def hkdf_sha256(
    *, ikm: bytes, salt: bytes, info: bytes, length: int = HASH_BYTES
) -> bytes:
    """HKDF-SHA256 with explicit, domain-separated inputs."""

    _require_bytes(ikm, "ikm")
    _require_bytes(salt, "salt")
    _require_bytes(info, "info")
    if not isinstance(length, int) or isinstance(length, bool):
        raise CryptoError("HKDF length must be an integer")
    if length < 1 or length > 255 * HASH_BYTES:
        raise CryptoError("HKDF length out of range")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def hmac_sha256(*, key: bytes, message: bytes) -> bytes:
    """HMAC-SHA256 (used later for key confirmation)."""

    _require_bytes(key, "HMAC key")
    _require_bytes(message, "HMAC message")
    return _hmac.new(key, message, hashlib.sha256).digest()


def constant_time_equal(left: bytes, right: bytes) -> bool:
    """Constant-time byte-string comparison."""

    _require_bytes(left, "left")
    _require_bytes(right, "right")
    return _hmac.compare_digest(left, right)
