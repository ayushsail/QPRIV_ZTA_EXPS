"""Canonical signed key package for the E11 handshake.

The ML-DSA signature covers the complete canonical package bytes, including the
ML-KEM public key. The key ID is SHA-256 of the ML-KEM public key, and the
signing-key ID is SHA-256 of the pinned ML-DSA verification key.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from . import canonical
from .crypto import (
    SIGNATURE_BYTES,
    CryptoError,
    SigKeyPair,
    kem_key_id,
    sign,
    signature_key_id,
    verify_signature,
)
from .errors import ProtocolRejection, Reason

KEY_PACKAGE_DOMAIN = "qpriv-zta/e11/key-package"
SIGNED_KEY_PACKAGE_DOMAIN = "qpriv-zta/e11/server-key-exchange"

# FIPS 204 context string; 27 bytes, well inside the 255-byte limit.
KEY_PACKAGE_SIGNING_CONTEXT = b"QPriv-ZTA-E11-KeyPackage-v1"

_FIELD_TYPES: dict[str, type] = {
    "server_id": str,
    "signing_key_id": bytes,
    "session_id": bytes,
    "client_nonce": bytes,
    "resource": str,
    "protocol_version": int,
    "kem_algorithm": str,
    "sig_algorithm": str,
    "kem_public_key": bytes,
    "key_id": bytes,
    "not_before": int,
    "not_after": int,
    "epoch": int,
}

REQUIRED_FIELDS = frozenset(_FIELD_TYPES)


def _check_fields(fields: Mapping[str, object]) -> None:
    if not isinstance(fields, Mapping):
        raise ProtocolRejection(
            Reason.FIELD_SET_MISMATCH, "package fields must be a mapping"
        )
    present = set(fields)
    if present != REQUIRED_FIELDS:
        missing = sorted(REQUIRED_FIELDS - present)
        extra = sorted(present - REQUIRED_FIELDS)
        raise ProtocolRejection(
            Reason.FIELD_SET_MISMATCH,
            f"missing={missing} extra={extra}",
        )
    for name, expected_type in _FIELD_TYPES.items():
        value = fields[name]
        if expected_type is int:
            if not isinstance(value, int) or isinstance(value, bool):
                raise ProtocolRejection(
                    Reason.FIELD_TYPE_MISMATCH,
                    f"field {name!r} must be an integer",
                )
        elif not isinstance(value, expected_type):
            raise ProtocolRejection(
                Reason.FIELD_TYPE_MISMATCH,
                f"field {name!r} has the wrong type",
            )


@dataclass(frozen=True)
class KeyPackage:
    server_id: str
    signing_key_id: bytes
    session_id: bytes
    client_nonce: bytes
    resource: str
    protocol_version: int
    kem_algorithm: str
    sig_algorithm: str
    kem_public_key: bytes
    key_id: bytes
    not_before: int
    not_after: int
    epoch: int

    def to_fields(self) -> dict[str, object]:
        fields: dict[str, object] = {
            "server_id": self.server_id,
            "signing_key_id": self.signing_key_id,
            "session_id": self.session_id,
            "client_nonce": self.client_nonce,
            "resource": self.resource,
            "protocol_version": self.protocol_version,
            "kem_algorithm": self.kem_algorithm,
            "sig_algorithm": self.sig_algorithm,
            "kem_public_key": self.kem_public_key,
            "key_id": self.key_id,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "epoch": self.epoch,
        }
        _check_fields(fields)
        return fields

    @classmethod
    def from_fields(cls, fields: Mapping[str, object]) -> KeyPackage:
        _check_fields(fields)
        return cls(
            server_id=fields["server_id"],  # type: ignore[arg-type]
            signing_key_id=fields["signing_key_id"],  # type: ignore[arg-type]
            session_id=fields["session_id"],  # type: ignore[arg-type]
            client_nonce=fields["client_nonce"],  # type: ignore[arg-type]
            resource=fields["resource"],  # type: ignore[arg-type]
            protocol_version=fields["protocol_version"],  # type: ignore[arg-type]
            kem_algorithm=fields["kem_algorithm"],  # type: ignore[arg-type]
            sig_algorithm=fields["sig_algorithm"],  # type: ignore[arg-type]
            kem_public_key=fields["kem_public_key"],  # type: ignore[arg-type]
            key_id=fields["key_id"],  # type: ignore[arg-type]
            not_before=fields["not_before"],  # type: ignore[arg-type]
            not_after=fields["not_after"],  # type: ignore[arg-type]
            epoch=fields["epoch"],  # type: ignore[arg-type]
        )

    def encode(self) -> bytes:
        return canonical.encode(KEY_PACKAGE_DOMAIN, self.to_fields())

    @classmethod
    def decode(cls, blob: bytes) -> KeyPackage:
        try:
            fields = canonical.decode(
                blob, expected_domain=KEY_PACKAGE_DOMAIN
            )
        except canonical.CanonicalEncodingError as exc:
            raise ProtocolRejection(
                Reason.MALFORMED_ENCODING, str(exc)
            ) from exc
        return cls.from_fields(fields)

    def has_consistent_key_id(self) -> bool:
        try:
            return self.key_id == kem_key_id(self.kem_public_key)
        except CryptoError:
            return False


@dataclass(frozen=True)
class SignedKeyPackage:
    """The exact canonical package bytes plus the ML-DSA signature."""

    package_bytes: bytes
    signature: bytes

    def encode(self) -> bytes:
        if not isinstance(self.package_bytes, bytes):
            raise ProtocolRejection(
                Reason.FIELD_TYPE_MISMATCH, "package must be bytes"
            )
        if not isinstance(self.signature, bytes):
            raise ProtocolRejection(
                Reason.FIELD_TYPE_MISMATCH, "signature must be bytes"
            )
        return canonical.encode(
            SIGNED_KEY_PACKAGE_DOMAIN,
            {
                "package": self.package_bytes,
                "signature": self.signature,
            },
        )

    @classmethod
    def decode(cls, blob: bytes) -> SignedKeyPackage:
        try:
            fields = canonical.decode(
                blob, expected_domain=SIGNED_KEY_PACKAGE_DOMAIN
            )
        except canonical.CanonicalEncodingError as exc:
            raise ProtocolRejection(
                Reason.MALFORMED_ENCODING, str(exc)
            ) from exc
        if set(fields) != {"package", "signature"}:
            raise ProtocolRejection(
                Reason.FIELD_SET_MISMATCH,
                "server key exchange must contain package and signature",
            )
        package_bytes = fields["package"]
        signature = fields["signature"]
        if not isinstance(package_bytes, bytes) or not isinstance(
            signature, bytes
        ):
            raise ProtocolRejection(
                Reason.FIELD_TYPE_MISMATCH,
                "package and signature must be bytes",
            )
        return cls(package_bytes=package_bytes, signature=signature)

    def package(self) -> KeyPackage:
        return KeyPackage.decode(self.package_bytes)


def sign_key_package(
    signing_keypair: SigKeyPair, package: KeyPackage
) -> SignedKeyPackage:
    """Sign the complete canonical package with the dedicated context."""

    if not isinstance(signing_keypair, SigKeyPair):
        raise TypeError("signing_keypair must be a SigKeyPair")
    package_bytes = package.encode()
    signature = sign(
        signing_keypair,
        package_bytes,
        context=KEY_PACKAGE_SIGNING_CONTEXT,
    )
    if len(signature) != SIGNATURE_BYTES:
        raise ProtocolRejection(
            Reason.CRYPTO_FAILURE, "unexpected signature length"
        )
    return SignedKeyPackage(
        package_bytes=package_bytes, signature=signature
    )


def verify_key_package_signature(
    pinned_public_key: bytes, signed: SignedKeyPackage
) -> bool:
    """Verify the package signature under the locally pinned key only."""

    if not isinstance(signed, SignedKeyPackage):
        return False
    return verify_signature(
        pinned_public_key,
        signed.signature,
        signed.package_bytes,
        context=KEY_PACKAGE_SIGNING_CONTEXT,
    )


def signing_key_id_for(keypair: SigKeyPair) -> bytes:
    """Convenience wrapper used by the server when assembling a package."""

    return signature_key_id(keypair.public_key)
