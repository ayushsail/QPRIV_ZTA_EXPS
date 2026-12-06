"""Authentication packet and challenge records for E8.

The packet reuses the frozen E7 public signals and proof. E8 adds an envelope
with a challenge identifier, epoch and monotonic counter. Only public values are
stored: the E8 packet contains the Groth16 proof (public group elements), the
nine public signals, and public envelope metadata. It never contains the E7
private witness (``w_prime``, ``helper_data``, ``codeword`` or the device
secret limbs).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from typing import Any, Mapping

PUBLIC_SIGNAL_NAMES: tuple[str, ...] = (
    "commitment",
    "helper_hash",
    "nonce",
    "session_id",
    "resource_id",
    "transcript_hi",
    "transcript_lo",
    "protocol_tag",
    "context_tag",
)
PUBLIC_SIGNAL_INDEX: dict[str, int] = {
    name: index for index, name in enumerate(PUBLIC_SIGNAL_NAMES)
}

PACKET_KEYS = frozenset(
    {
        "packet_version",
        "challenge_id",
        "epoch",
        "counter",
        "public_signals",
        "proof",
    }
)
PROOF_KEYS = frozenset({"pi_a", "pi_b", "pi_c", "protocol", "curve"})


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class AuthPacket:
    """A public authentication packet suitable for replay testing."""

    challenge_id: str
    epoch: int
    counter: int
    public_signals: tuple[str, ...]
    proof: Mapping[str, Any]
    packet_version: int = 1

    def validate(self) -> None:
        if not isinstance(self.packet_version, int) or self.packet_version != 1:
            raise ValueError("packet_version must be 1")
        if not isinstance(self.challenge_id, str):
            raise ValueError("challenge_id must be a string")
        if not self.challenge_id.strip():
            raise ValueError("challenge_id must not be empty")
        if not isinstance(self.epoch, int) or self.epoch < 0:
            raise ValueError("epoch must be a non-negative integer")
        if not isinstance(self.counter, int) or self.counter < 0:
            raise ValueError("counter must be a non-negative integer")
        if len(self.public_signals) != len(PUBLIC_SIGNAL_NAMES):
            raise ValueError(
                f"expected {len(PUBLIC_SIGNAL_NAMES)} public signals, "
                f"got {len(self.public_signals)}"
            )
        for name, value in zip(PUBLIC_SIGNAL_NAMES, self.public_signals):
            if not isinstance(value, str) or not value.isdigit():
                raise ValueError(f"public signal {name} must be a decimal string")
        if not isinstance(self.proof, Mapping):
            raise ValueError("proof must be a JSON object")
        if not all(key in self.proof for key in ("pi_a", "pi_b", "pi_c")):
            raise ValueError("proof must contain pi_a, pi_b and pi_c")

    def signal(self, name: str) -> str:
        try:
            return self.public_signals[PUBLIC_SIGNAL_INDEX[name]]
        except KeyError as exc:
            raise KeyError(f"unknown public signal: {name}") from exc

    def with_public_signal(self, name: str, value: str) -> "AuthPacket":
        index = PUBLIC_SIGNAL_INDEX[name]
        signals = list(self.public_signals)
        signals[index] = value
        return replace(self, public_signals=tuple(signals))

    def with_envelope(self, **changes: Any) -> "AuthPacket":
        return replace(self, **changes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "packet_version": self.packet_version,
            "challenge_id": self.challenge_id,
            "epoch": self.epoch,
            "counter": self.counter,
            "public_signals": list(self.public_signals),
            "proof": dict(self.proof),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    def sha256(self) -> str:
        return hashlib.sha256(_canonical_json(self.to_dict()).encode("utf-8")).hexdigest()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AuthPacket":
        signals = data.get("public_signals")
        if not isinstance(signals, list):
            raise ValueError("public_signals must be a list")
        proof = data.get("proof")
        if not isinstance(proof, Mapping):
            raise ValueError("proof must be an object")
        packet = cls(
            challenge_id=str(data.get("challenge_id", "")),
            epoch=int(data.get("epoch", 0)),
            counter=int(data.get("counter", 0)),
            public_signals=tuple(str(value) for value in signals),
            proof=dict(proof),
            packet_version=int(data.get("packet_version", 1)),
        )
        packet.validate()
        return packet


@dataclass(frozen=True)
class Challenge:
    """Verifier-side public challenge record.

    The nine public signals are stored exactly as the proof must present them.
    ``epoch`` and ``counter`` are envelope-level freshness metadata: they are
    checked by the verifier but are not bound by the frozen E7 circuit.
    """

    challenge_id: str
    principal_id: str
    epoch: int
    counter: int
    public_signals: tuple[str, ...]
    issued_at: float
    expires_at: float

    @property
    def nonce(self) -> str:
        return self.public_signals[PUBLIC_SIGNAL_INDEX["nonce"]]

    @property
    def session_id(self) -> str:
        return self.public_signals[PUBLIC_SIGNAL_INDEX["session_id"]]

    @property
    def resource_id(self) -> str:
        return self.public_signals[PUBLIC_SIGNAL_INDEX["resource_id"]]

    @property
    def transcript_hi(self) -> str:
        return self.public_signals[PUBLIC_SIGNAL_INDEX["transcript_hi"]]

    @property
    def transcript_lo(self) -> str:
        return self.public_signals[PUBLIC_SIGNAL_INDEX["transcript_lo"]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "principal_id": self.principal_id,
            "epoch": self.epoch,
            "counter": self.counter,
            "public_signals": list(self.public_signals),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_packet(
        cls,
        packet: AuthPacket,
        *,
        principal_id: str,
        issued_at: float,
        expires_at: float,
    ) -> "Challenge":
        packet.validate()
        return cls(
            challenge_id=packet.challenge_id,
            principal_id=principal_id,
            epoch=packet.epoch,
            counter=packet.counter,
            public_signals=tuple(packet.public_signals),
            issued_at=issued_at,
            expires_at=expires_at,
        )


@dataclass(frozen=True)
class RequestContext:
    """What the verifier believes about the current request."""

    principal_id: str
    session_id: str
    resource_id: str
    epoch: int
    now: float | None = None


def packet_contains_private_material(packet: AuthPacket) -> bool:
    """Return True if the packet exposes E7 witness or secret material.

    The check is deliberately conservative: the packet must have exactly the
    documented public keys and must not contain witness-like field names.
    """
    data = packet.to_dict()
    if set(data) != PACKET_KEYS:
        return True
    proof = data.get("proof", {})
    if not isinstance(proof, dict) or not set(proof).issubset(PROOF_KEYS):
        return True
    text = _canonical_json(data).lower()
    forbidden = (
        "w_prime",
        "witness",
        "helper_data",
        "codeword",
        "secret_hi",
        "secret_lo",
        "device_secret",
    )
    return any(token in text for token in forbidden)
