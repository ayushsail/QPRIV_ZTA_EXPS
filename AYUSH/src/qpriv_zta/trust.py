"""Immutable pinned trust store for E11.

The trust anchor is a per-server ML-DSA-65 public key that is configured
locally. Nothing in the handshake can add, replace or remove a pin. This is
public-key pinning, **not** X.509 certificate-chain validation.

The JSON configuration accepted by :meth:`TrustStore.from_json_file` is
deliberately strict: it must contain exactly the ``format`` and ``servers``
keys, and the server entries contain hex-encoded public keys only. Extra keys
(for example an accidentally included private seed) are rejected.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from .crypto import (
    SIG_PUBLIC_KEY_BYTES,
    CryptoError,
    parse_sig_public_key,
    signature_key_id,
)
from .errors import ProtocolRejection, Reason
from .validation import is_valid_server_id

TRUST_STORE_FORMAT = "qpriv-zta-e11-trust-store-v1"

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


@dataclass(frozen=True)
class PinnedKey:
    """A locally configured verification key for one server identity."""

    server_id: str
    public_key: bytes = field(repr=False)
    key_id: bytes

    def __repr__(self) -> str:
        return (
            f"PinnedKey(server_id={self.server_id!r}, "
            f"key_id={self.key_id.hex()}, "
            f"public_key=<{len(self.public_key)} bytes>)"
        )


def _no_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


class TrustStore:
    """An immutable ``server_id -> PinnedKey`` mapping.

    There is intentionally no method that inserts, replaces or removes a pin.
    """

    __slots__ = ("_pins",)

    def __init__(self, pins: Mapping[str, bytes]) -> None:
        if not isinstance(pins, Mapping):
            raise ProtocolRejection(
                Reason.TRUST_STORE_INVALID, "pins must be a mapping"
            )
        if not pins:
            raise ProtocolRejection(
                Reason.TRUST_STORE_INVALID, "trust store must not be empty"
            )

        frozen: dict[str, PinnedKey] = {}
        for server_id, public_key in pins.items():
            if not is_valid_server_id(server_id):
                raise ProtocolRejection(
                    Reason.TRUST_STORE_INVALID,
                    f"invalid server id {server_id!r}",
                )
            if not isinstance(public_key, bytes):
                raise ProtocolRejection(
                    Reason.TRUST_STORE_INVALID,
                    f"public key for {server_id!r} must be bytes",
                )
            if len(public_key) != SIG_PUBLIC_KEY_BYTES:
                raise ProtocolRejection(
                    Reason.TRUST_STORE_INVALID,
                    f"public key for {server_id!r} has wrong length",
                )
            try:
                parse_sig_public_key(public_key)
            except CryptoError as exc:
                raise ProtocolRejection(
                    Reason.TRUST_STORE_INVALID,
                    f"invalid public key for {server_id!r}",
                ) from exc
            frozen[server_id] = PinnedKey(
                server_id=server_id,
                public_key=public_key,
                key_id=signature_key_id(public_key),
            )

        object.__setattr__(self, "_pins", MappingProxyType(frozen))

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("TrustStore is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("TrustStore is immutable")

    def lookup(self, server_id: str) -> PinnedKey:
        """Return the pinned key for ``server_id`` or fail closed."""

        try:
            return self._pins[server_id]
        except (KeyError, TypeError):
            raise ProtocolRejection(
                Reason.UNKNOWN_SERVER,
                f"no pinned key for server id {server_id!r}",
            ) from None

    def __contains__(self, server_id: object) -> bool:
        return server_id in self._pins

    def __len__(self) -> int:
        return len(self._pins)

    @property
    def server_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._pins))

    def __repr__(self) -> str:
        return f"TrustStore(server_ids={self.server_ids!r})"

    @classmethod
    def from_json_file(cls, path: str | Path) -> TrustStore:
        """Load a strict public-key-only trust-store configuration."""

        config_path = Path(path)
        try:
            text = config_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ProtocolRejection(
                Reason.TRUST_STORE_INVALID,
                f"cannot read trust store {config_path}",
            ) from exc

        try:
            data = json.loads(
                text, object_pairs_hook=_no_duplicate_json_keys
            )
        except ValueError as exc:
            raise ProtocolRejection(
                Reason.TRUST_STORE_INVALID, "trust store is not valid JSON"
            ) from exc

        if not isinstance(data, dict) or set(data) != {"format", "servers"}:
            raise ProtocolRejection(
                Reason.TRUST_STORE_INVALID,
                "trust store must contain exactly 'format' and 'servers'",
            )
        if data["format"] != TRUST_STORE_FORMAT:
            raise ProtocolRejection(
                Reason.TRUST_STORE_INVALID,
                "unsupported trust-store format",
            )

        servers = data["servers"]
        if not isinstance(servers, dict) or not servers:
            raise ProtocolRejection(
                Reason.TRUST_STORE_INVALID,
                "'servers' must be a non-empty object",
            )

        pins: dict[str, bytes] = {}
        for server_id, encoded_key in servers.items():
            if not is_valid_server_id(server_id):
                raise ProtocolRejection(
                    Reason.TRUST_STORE_INVALID,
                    f"invalid server id {server_id!r}",
                )
            if not isinstance(encoded_key, str) or not _HEX_RE.fullmatch(
                encoded_key
            ):
                raise ProtocolRejection(
                    Reason.TRUST_STORE_INVALID,
                    f"public key for {server_id!r} must be hex",
                )
            try:
                public_key = bytes.fromhex(encoded_key)
            except ValueError as exc:
                raise ProtocolRejection(
                    Reason.TRUST_STORE_INVALID,
                    f"invalid hex for server {server_id!r}",
                ) from exc
            if len(public_key) != SIG_PUBLIC_KEY_BYTES:
                raise ProtocolRejection(
                    Reason.TRUST_STORE_INVALID,
                    f"public key for {server_id!r} has wrong length",
                )
            pins[server_id] = public_key

        return cls(pins)
