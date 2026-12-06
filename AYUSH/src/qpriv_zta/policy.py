"""Fixed E11 suite, version and freshness policy.

E11 is deliberately not an algorithm-negotiation experiment. The protocol has
one approved configuration:

* ML-KEM-768
* ML-DSA-65
* protocol version 1

The client rejects any package that does not match this policy, even if the
package carries a valid signature from the pinned server key.
"""

from __future__ import annotations

from dataclasses import dataclass

from .crypto import KEM_ALGORITHM, SIG_ALGORITHM
from .errors import ProtocolRejection, Reason

PROTOCOL_VERSION = 1

ALLOWED_KEM_ALGORITHMS = frozenset({KEM_ALGORITHM})
ALLOWED_SIGNATURE_ALGORITHMS = frozenset({SIG_ALGORITHM})


@dataclass(frozen=True)
class ProtocolPolicy:
    protocol_version: int = PROTOCOL_VERSION
    kem_algorithm: str = KEM_ALGORITHM
    signature_algorithm: str = SIG_ALGORITHM
    max_package_lifetime_seconds: int = 120
    handshake_timeout_seconds: int = 300
    allowed_epochs: frozenset[int] | None = frozenset({0})

    def __post_init__(self) -> None:
        if (
            not isinstance(self.protocol_version, int)
            or isinstance(self.protocol_version, bool)
            or self.protocol_version < 1
        ):
            raise ValueError("protocol_version must be a positive integer")
        if self.kem_algorithm not in ALLOWED_KEM_ALGORITHMS:
            raise ValueError(
                f"unsupported KEM algorithm for E11: {self.kem_algorithm!r}"
            )
        if (
            self.signature_algorithm
            not in ALLOWED_SIGNATURE_ALGORITHMS
        ):
            raise ValueError(
                "unsupported signature algorithm for E11: "
                f"{self.signature_algorithm!r}"
            )
        for name in (
            "max_package_lifetime_seconds",
            "handshake_timeout_seconds",
        ):
            value = getattr(self, name)
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value < 1
            ):
                raise ValueError(f"{name} must be a positive integer")
        if self.allowed_epochs is not None:
            if not isinstance(self.allowed_epochs, frozenset):
                raise ValueError("allowed_epochs must be a frozenset or None")
            for epoch in self.allowed_epochs:
                if (
                    not isinstance(epoch, int)
                    or isinstance(epoch, bool)
                    or epoch < 0
                ):
                    raise ValueError(
                        "allowed_epochs must contain non-negative integers"
                    )

    def check_version(self, version: int) -> None:
        if version != self.protocol_version:
            raise ProtocolRejection(
                Reason.PROTOCOL_VERSION_MISMATCH,
                f"expected {self.protocol_version}, got {version!r}",
            )

    def check_suite(self, kem_algorithm: str, signature_algorithm: str) -> None:
        if kem_algorithm != self.kem_algorithm:
            raise ProtocolRejection(
                Reason.SUITE_NOT_ALLOWED,
                f"KEM suite {kem_algorithm!r} is not approved",
            )
        if signature_algorithm != self.signature_algorithm:
            raise ProtocolRejection(
                Reason.SUITE_NOT_ALLOWED,
                f"signature suite {signature_algorithm!r} is not approved",
            )

    def check_epoch(self, epoch: int) -> None:
        if self.allowed_epochs is not None and epoch not in self.allowed_epochs:
            raise ProtocolRejection(
                Reason.EPOCH_NOT_ALLOWED,
                f"epoch {epoch} is not in the allowed set",
            )

    def check_validity(
        self, not_before: int, not_after: int, now: int
    ) -> None:
        if not_before >= not_after:
            raise ProtocolRejection(
                Reason.INVALID_VALIDITY,
                "not_before must be less than not_after",
            )
        lifetime = not_after - not_before
        if lifetime > self.max_package_lifetime_seconds:
            raise ProtocolRejection(
                Reason.LIFETIME_EXCEEDED,
                f"package lifetime {lifetime}s exceeds policy",
            )
        if now < not_before:
            raise ProtocolRejection(
                Reason.NOT_YET_VALID,
                f"package is not valid before {not_before}",
            )
        if now > not_after:
            raise ProtocolRejection(
                Reason.EXPIRED,
                f"package expired at {not_after}",
            )
