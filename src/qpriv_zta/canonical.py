"""Canonical encodings for QPriv-ZTA protocol artefacts.

E6 signs a protocol descriptor. The descriptor encoding is frozen here so that
the signed bytes are deterministic and cannot depend on dictionary insertion
order, locale, or JSON whitespace.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
from typing import Any

DESCRIPTOR_DOMAIN = b"QPZTA/v1/descriptor\x00"
KEM_PUBLIC_KEY_DOMAIN = b"QPZTA/v1/kem-public-key\x00"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_hex(data: bytes) -> str:
    """Return a lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def domain_hash_hex(domain: bytes, data: bytes) -> str:
    """Hash a domain separator followed by data with SHA-256."""
    if not domain.endswith(b"\x00"):
        raise ValueError("domain separators must end with a NUL byte")
    return sha256_hex(domain + data)


def hash_kem_public_key(public_key: bytes) -> str:
    """Return the domain-separated SHA-256 fingerprint of an ML-KEM public key."""
    if not public_key:
        raise ValueError("ML-KEM public key must not be empty")
    return domain_hash_hex(KEM_PUBLIC_KEY_DOMAIN, public_key)


def parse_iso8601(value: str) -> datetime:
    """Parse an ISO-8601 timestamp and return an aware UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty ISO-8601 string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class ProtocolDescriptor:
    """Descriptor authenticated by the server's ML-DSA signing key.

    The field set is intentionally explicit. Adding, removing or renaming a
    field changes the signed bytes and therefore changes the signature
    domain; do this only with a protocol version bump.
    """

    protocol: str
    protocol_version: str
    descriptor_type: str
    server_identity: str
    kem_algorithm: str
    kem_public_key_sha256: str
    key_id: str
    signature_algorithm: str
    not_before: str
    not_after: str
    session_id: str
    challenge_id: str

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field.name} must be a non-empty string")

        if not _SHA256_HEX_RE.fullmatch(self.kem_public_key_sha256):
            raise ValueError("kem_public_key_sha256 must be 64 lowercase hex characters")

        start = parse_iso8601(self.not_before)
        end = parse_iso8601(self.not_after)
        if end <= start:
            raise ValueError("not_after must be later than not_before")

    def to_dict(self) -> dict[str, Any]:
        """Return the descriptor as a plain dictionary."""
        return asdict(self)

    def canonical_json(self) -> str:
        """Return the canonical JSON representation (without domain prefix)."""
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )

    def canonical_bytes(self) -> bytes:
        """Return the exact bytes that are signed and verified."""
        return DESCRIPTOR_DOMAIN + self.canonical_json().encode("utf-8")

    def digest_hex(self) -> str:
        """Return the SHA-256 digest of the canonical signed bytes."""
        return sha256_hex(self.canonical_bytes())


def descriptor_field_names() -> tuple[str, ...]:
    """Return the descriptor field names in declaration order."""
    return tuple(field.name for field in fields(ProtocolDescriptor))
