"""Deliberately insecure negative control for P3/P4 only.

This module is **not** part of the QPriv-ZTA E11 reference protocol and must
never be used to make a claim about the real protocol. It exists solely so the
P3 attack harness can demonstrate that each attack succeeds when the
corresponding protection is removed, which validates that the attacks and
oracles are meaningful.

The control subclasses the reference :class:`~qpriv_zta.handshake.Client` and
turns individual checks into no-ops. Every weakness is explicit and opt-in:
``NaiveControlConfig()`` is strict, and ``NaiveControlConfig.naive()`` disables
everything. The reference client in ``src/`` has no insecure switch.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from qpriv_zta.crypto import (
    SIG_PUBLIC_KEY_BYTES,
    CryptoError,
    parse_sig_public_key,
    signature_key_id,
)
from qpriv_zta.clock import SystemClock
from qpriv_zta.errors import ProtocolRejection, Reason
from qpriv_zta.handshake import (
    Client,
    ClientHello,
    ClientKemCiphertext,
    Server,
    _ClientSession,
)
from qpriv_zta.keypackage import KeyPackage, SignedKeyPackage
from qpriv_zta.trust import PinnedKey


class NaiveWeakness(StrEnum):
    """A named protection that the negative control can remove."""

    TRUST_PINNING = "trust_pinning"
    SIGNATURE = "signature"
    IDENTITY_BINDING = "identity_binding"
    SIGNING_KEY_ID = "signing_key_id"
    VERSION_POLICY = "version_policy"
    SUITE_POLICY = "suite_policy"
    KEM_KEY_ENCODING = "kem_key_encoding"
    KEM_KEY_ID = "kem_key_id"
    FRESHNESS = "freshness"
    SESSION_BINDING = "session_binding"
    RESOURCE_BINDING = "resource_binding"
    EPOCH_POLICY = "epoch_policy"
    SERVER_FRESHNESS = "server_freshness"
    CONSUMED_STATE = "consumed_state"
    CLIENT_CONSUMED_STATE = "client_consumed_state"


ALL_WEAKNESSES = frozenset(NaiveWeakness)


@dataclass(frozen=True)
class NaiveControlConfig:
    """The set of protections to remove from the negative control.

    The default removes nothing, so accidentally constructing a control client
    without an explicit configuration keeps the reference behaviour.
    """

    disabled: frozenset[NaiveWeakness] = frozenset()

    def __post_init__(self) -> None:
        disabled = self.disabled
        if isinstance(disabled, NaiveWeakness) or not isinstance(
            disabled, (set, frozenset)
        ):
            raise ValueError("disabled must be a set of NaiveWeakness values")
        for item in disabled:
            if not isinstance(item, NaiveWeakness):
                raise ValueError(
                    f"disabled contains a non-NaiveWeakness value: {item!r}"
                )
        object.__setattr__(self, "disabled", frozenset(disabled))

    @classmethod
    def strict(cls) -> NaiveControlConfig:
        return cls(frozenset())

    @classmethod
    def naive(cls) -> NaiveControlConfig:
        return cls(ALL_WEAKNESSES)

    def disables(self, weakness: NaiveWeakness) -> bool:
        return weakness in self.disabled

    def __repr__(self) -> str:
        names = ", ".join(sorted(item.value for item in self.disabled))
        return f"NaiveControlConfig(disabled={{{names}}})"


class NaiveControlClient(Client):
    """A reference client with explicitly selected checks removed.

    ``network_signing_key`` models the naive assumption that the verification
    key delivered alongside a message can be trusted. It is required when
    ``TRUST_PINNING`` is disabled and is ignored otherwise.
    """

    def __init__(
        self,
        *,
        control: NaiveControlConfig | None = None,
        network_signing_key: bytes | None = None,
        **client_kwargs: object,
    ) -> None:
        resolved_control = (
            control if control is not None else NaiveControlConfig()
        )
        if not isinstance(resolved_control, NaiveControlConfig):
            raise TypeError("control must be a NaiveControlConfig")

        if network_signing_key is not None:
            if not isinstance(network_signing_key, bytes):
                raise TypeError("network_signing_key must be bytes")
            if len(network_signing_key) != SIG_PUBLIC_KEY_BYTES:
                raise ValueError("network_signing_key has the wrong length")
            try:
                parse_sig_public_key(network_signing_key)
            except CryptoError as exc:
                raise ValueError(
                    "network_signing_key is not a valid ML-DSA key"
                ) from exc

        if (
            resolved_control.disables(NaiveWeakness.TRUST_PINNING)
            and network_signing_key is None
        ):
            raise ValueError(
                "network_signing_key is required when trust pinning is "
                "disabled"
            )

        super().__init__(**client_kwargs)  # type: ignore[arg-type]
        self._control = resolved_control
        self._network_signing_key = network_signing_key

    @property
    def control(self) -> NaiveControlConfig:
        return self._control

    def _pinned_key_for(self, session: _ClientSession) -> PinnedKey:
        if self._control.disables(NaiveWeakness.TRUST_PINNING):
            # The negative control believes whichever verification key was
            # delivered over the same untrusted channel.
            assert self._network_signing_key is not None
            return PinnedKey(
                server_id=session.expected_server_id,
                public_key=self._network_signing_key,
                key_id=signature_key_id(self._network_signing_key),
            )
        return super()._pinned_key_for(session)

    def _verify_package_signature(
        self, pinned: PinnedKey, signed: SignedKeyPackage
    ) -> None:
        if self._control.disables(NaiveWeakness.SIGNATURE):
            return
        super()._verify_package_signature(pinned, signed)

    def _check_identity(
        self, package: KeyPackage, session: _ClientSession
    ) -> None:
        if self._control.disables(NaiveWeakness.IDENTITY_BINDING):
            return
        super()._check_identity(package, session)

    def _check_signing_key_id(
        self, package: KeyPackage, pinned: PinnedKey
    ) -> None:
        if self._control.disables(NaiveWeakness.SIGNING_KEY_ID):
            return
        super()._check_signing_key_id(package, pinned)

    def _check_version(
        self, package: KeyPackage, session: _ClientSession
    ) -> None:
        if self._control.disables(NaiveWeakness.VERSION_POLICY):
            return
        super()._check_version(package, session)

    def _check_suite(
        self, package: KeyPackage, session: _ClientSession
    ) -> None:
        if self._control.disables(NaiveWeakness.SUITE_POLICY):
            return
        super()._check_suite(package, session)

    def _check_kem_public_key(self, package: KeyPackage) -> None:
        if self._control.disables(NaiveWeakness.KEM_KEY_ENCODING):
            return
        super()._check_kem_public_key(package)

    def _check_key_id(self, package: KeyPackage) -> None:
        if self._control.disables(NaiveWeakness.KEM_KEY_ID):
            return
        super()._check_key_id(package)

    def _check_validity(self, package: KeyPackage) -> None:
        if self._control.disables(NaiveWeakness.FRESHNESS):
            return
        super()._check_validity(package)

    def _check_session_binding(
        self, package: KeyPackage, session: _ClientSession
    ) -> None:
        if self._control.disables(NaiveWeakness.SESSION_BINDING):
            return
        if self._control.disables(NaiveWeakness.RESOURCE_BINDING):
            # Keep session and nonce binding, but deliberately drop only the
            # resource/audience comparison.
            if package.session_id != session.session_id:
                raise ProtocolRejection(
                    Reason.SESSION_MISMATCH,
                    "naive control: session id differs from the client hello",
                )
            if package.client_nonce != session.client_nonce:
                raise ProtocolRejection(
                    Reason.NONCE_MISMATCH,
                    "naive control: client nonce differs from the client hello",
                )
            return
        super()._check_session_binding(package, session)

    def _check_epoch(self, package: KeyPackage) -> None:
        if self._control.disables(NaiveWeakness.EPOCH_POLICY):
            return
        super()._check_epoch(package)

    def receive_server_key_package(self, message: bytes) -> bytes:
        if self._control.disables(NaiveWeakness.CLIENT_CONSUMED_STATE):
            # Deliberately forget that this client session already processed
            # a package, allowing a second package to replace its session
            # keys. The protected client rejects the second package.
            session = self._session
            if session is not None and session.keys is not None:
                session.keys = None
                session.transcript_hash = None
                session.client_finished = None
        return super().receive_server_key_package(message)

    def __repr__(self) -> str:
        return (
            f"NaiveControlClient(control={self._control!r}, "
            "network_signing_key=<redacted-or-none>)"
        )


class _FreshnessBypassClock:
    """Clamp the server clock to the first package's ``not_after``.

    Used only when ``SERVER_FRESHNESS`` is deliberately disabled. The server
    still performs its normal freshness comparison; the clamp makes the
    comparison see a time at the expiry boundary instead of a later time.
    """

    __slots__ = ("_inner", "_cap")

    def __init__(self, inner: object) -> None:
        self._inner = inner
        self._cap: int | None = None

    def now(self) -> int:
        now = self._inner.now()  # type: ignore[attr-defined]
        if self._cap is None:
            return now
        return min(now, self._cap)

    def set_cap(self, cap: int) -> None:
        self._cap = cap


class NaiveControlServer(Server):
    """A reference server with explicitly selected checks removed.

    Only server-side weaknesses are honoured. Client-side weaknesses are
    ignored, so a test cannot accidentally claim that the server disabled a
    check it did not disable.
    """

    def __init__(
        self,
        *,
        control: NaiveControlConfig | None = None,
        **server_kwargs: object,
    ) -> None:
        resolved_control = (
            control if control is not None else NaiveControlConfig()
        )
        if not isinstance(resolved_control, NaiveControlConfig):
            raise TypeError("control must be a NaiveControlConfig")

        self._control = resolved_control
        self._freshness_clock: _FreshnessBypassClock | None = None
        if resolved_control.disables(NaiveWeakness.SERVER_FRESHNESS):
            inner_clock = server_kwargs.get("clock")
            if inner_clock is None:
                inner_clock = SystemClock()
            self._freshness_clock = _FreshnessBypassClock(inner_clock)
            server_kwargs["clock"] = self._freshness_clock

        super().__init__(**server_kwargs)  # type: ignore[arg-type]

    @property
    def control(self) -> NaiveControlConfig:
        return self._control

    def receive_client_hello(self, message: bytes) -> bytes:
        result = super().receive_client_hello(message)
        if self._freshness_clock is not None:
            session_id = ClientHello.decode(message).session_id
            state = self._pending.get(session_id)
            if state is not None:
                self._freshness_clock.set_cap(state.not_after)
        return result

    def receive_client_ciphertext(self, message: bytes):
        if not self._control.disables(NaiveWeakness.CONSUMED_STATE):
            return super().receive_client_ciphertext(message)

        # Deliberately retain the pending state after a successful
        # decapsulation so that the same client ciphertext can be replayed.
        # The protected server consumes the session before confirmation.
        session_id = ClientKemCiphertext.decode(message).session_id
        state = self._pending.get(session_id)
        kem_keypair = state.kem_keypair if state is not None else None
        result = super().receive_client_ciphertext(message)
        if state is not None and kem_keypair is not None:
            state.kem_keypair = kem_keypair
            self._pending[session_id] = state
            self._consumed.discard(session_id)
        return result

    def __repr__(self) -> str:
        return (
            f"NaiveControlServer(control={self._control!r}, "
            f"server_id={self.server_id!r})"
        )
