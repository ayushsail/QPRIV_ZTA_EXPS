"""Protected ML-KEM-768 handshake for E11.

Direction (fixed):

1. Client  -> Server : ClientHello
2. Server  -> Client : signed ML-KEM key package
3. Client  -> Server : ML-KEM ciphertext + ClientFinished
4. Server  -> Client : ServerFinished

The client is the encapsulating party. The server creates an ephemeral ML-KEM
key pair for each handshake and keeps it in pending session state until the
matching ciphertext arrives.

All validation is fail-closed. Encapsulation is instrumented with a counter and
is only reached after every signature, trust, identity, policy, key-ID,
freshness and session-binding check has succeeded.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field

from . import canonical
from .clock import Clock, SystemClock
from .crypto import (
    KEM_CIPHERTEXT_BYTES,
    KEM_PUBLIC_KEY_BYTES,
    SHARED_SECRET_BYTES,
    CryptoError,
    EncapsulationResult,
    KemKeyPair,
    SigKeyPair,
    constant_time_equal,
    decapsulate,
    encapsulate,
    generate_kem_keypair,
    hkdf_sha256,
    hmac_sha256,
    kem_key_id,
    parse_kem_public_key,
    sha256,
    signature_key_id,
)
from .errors import ProtocolRejection, Reason
from .keypackage import (
    KeyPackage,
    SignedKeyPackage,
    sign_key_package,
    verify_key_package_signature,
)
from .policy import ProtocolPolicy
from .trust import PinnedKey, TrustStore
from .validation import is_valid_resource, is_valid_server_id

CLIENT_HELLO_DOMAIN = "qpriv-zta/e11/client-hello"
CLIENT_CIPHERTEXT_DOMAIN = "qpriv-zta/e11/client-ciphertext"
SERVER_FINISHED_DOMAIN = "qpriv-zta/e11/server-finished"
TRANSCRIPT_DOMAIN = "qpriv-zta/e11/transcript"

SESSION_ID_BYTES = 32
CLIENT_NONCE_BYTES = 32
CONFIRMATION_BYTES = 32

CLIENT_FINISHED_LABEL = b"QPriv-ZTA-E11-ClientFinished-v1"
SERVER_FINISHED_LABEL = b"QPriv-ZTA-E11-ServerFinished-v1"
KDF_INFO_PREFIX = b"QPriv-ZTA-E11-v1/"

_CLIENT_HELLO_TYPES: dict[str, type] = {
    "session_id": bytes,
    "client_nonce": bytes,
    "expected_server_id": str,
    "offered_kem": str,
    "offered_sig": str,
    "requested_resource": str,
    "protocol_version": int,
}

_CLIENT_CIPHERTEXT_TYPES: dict[str, type] = {
    "session_id": bytes,
    "kem_ciphertext": bytes,
    "client_finished": bytes,
}

_SERVER_FINISHED_TYPES: dict[str, type] = {
    "session_id": bytes,
    "server_finished": bytes,
}


def _decode_message(
    blob: bytes, domain: str, field_types: dict[str, type]
) -> dict[str, object]:
    try:
        fields = canonical.decode(blob, expected_domain=domain)
    except canonical.CanonicalEncodingError as exc:
        raise ProtocolRejection(
            Reason.MALFORMED_ENCODING, str(exc)
        ) from exc

    if set(fields) != set(field_types):
        raise ProtocolRejection(
            Reason.FIELD_SET_MISMATCH,
            f"unexpected message fields in {domain!r}",
        )
    for name, expected_type in field_types.items():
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
    return fields


def _encode_message(domain: str, fields: dict[str, object]) -> bytes:
    try:
        return canonical.encode(domain, fields)  # type: ignore[arg-type]
    except canonical.CanonicalEncodingError as exc:
        raise ProtocolRejection(
            Reason.MALFORMED_STRUCTURE, str(exc)
        ) from exc


def _require_fixed_bytes(value: object, length: int, what: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != length:
        raise ProtocolRejection(
            Reason.MALFORMED_STRUCTURE,
            f"{what} must be {length} bytes",
        )
    return value


def _require_algorithm(value: object, what: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or len(value) > 64
    ):
        raise ProtocolRejection(
            Reason.MALFORMED_STRUCTURE,
            f"{what} must be a short ASCII identifier",
        )
    return value


@dataclass(frozen=True)
class ClientHello:
    session_id: bytes
    client_nonce: bytes
    expected_server_id: str
    offered_kem: str
    offered_sig: str
    requested_resource: str
    protocol_version: int

    def validate_structure(self) -> None:
        _require_fixed_bytes(
            self.session_id, SESSION_ID_BYTES, "session id"
        )
        _require_fixed_bytes(
            self.client_nonce, CLIENT_NONCE_BYTES, "client nonce"
        )
        if not is_valid_server_id(self.expected_server_id):
            raise ProtocolRejection(
                Reason.MALFORMED_STRUCTURE,
                "invalid expected server id",
            )
        if not is_valid_resource(self.requested_resource):
            raise ProtocolRejection(
                Reason.MALFORMED_STRUCTURE, "invalid requested resource"
            )
        _require_algorithm(self.offered_kem, "offered KEM")
        _require_algorithm(self.offered_sig, "offered signature")
        if (
            not isinstance(self.protocol_version, int)
            or isinstance(self.protocol_version, bool)
            or self.protocol_version < 1
        ):
            raise ProtocolRejection(
                Reason.MALFORMED_STRUCTURE,
                "protocol version must be a positive integer",
            )

    def encode(self) -> bytes:
        self.validate_structure()
        return _encode_message(
            CLIENT_HELLO_DOMAIN,
            {
                "session_id": self.session_id,
                "client_nonce": self.client_nonce,
                "expected_server_id": self.expected_server_id,
                "offered_kem": self.offered_kem,
                "offered_sig": self.offered_sig,
                "requested_resource": self.requested_resource,
                "protocol_version": self.protocol_version,
            },
        )

    @classmethod
    def decode(cls, blob: bytes) -> ClientHello:
        fields = _decode_message(
            blob, CLIENT_HELLO_DOMAIN, _CLIENT_HELLO_TYPES
        )
        return cls(
            session_id=fields["session_id"],  # type: ignore[arg-type]
            client_nonce=fields["client_nonce"],  # type: ignore[arg-type]
            expected_server_id=fields["expected_server_id"],  # type: ignore[arg-type]
            offered_kem=fields["offered_kem"],  # type: ignore[arg-type]
            offered_sig=fields["offered_sig"],  # type: ignore[arg-type]
            requested_resource=fields["requested_resource"],  # type: ignore[arg-type]
            protocol_version=fields["protocol_version"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class ClientKemCiphertext:
    """Client -> server: ML-KEM ciphertext and ClientFinished."""

    session_id: bytes
    kem_ciphertext: bytes
    client_finished: bytes

    def validate_structure(self) -> None:
        _require_fixed_bytes(
            self.session_id, SESSION_ID_BYTES, "session id"
        )
        if len(self.kem_ciphertext) != KEM_CIPHERTEXT_BYTES:
            raise ProtocolRejection(
                Reason.CIPHERTEXT_INVALID,
                "ML-KEM ciphertext has the wrong length",
            )
        _require_fixed_bytes(
            self.client_finished,
            CONFIRMATION_BYTES,
            "client confirmation tag",
        )

    def encode(self) -> bytes:
        self.validate_structure()
        return _encode_message(
            CLIENT_CIPHERTEXT_DOMAIN,
            {
                "session_id": self.session_id,
                "kem_ciphertext": self.kem_ciphertext,
                "client_finished": self.client_finished,
            },
        )

    @classmethod
    def decode(cls, blob: bytes) -> ClientKemCiphertext:
        fields = _decode_message(
            blob, CLIENT_CIPHERTEXT_DOMAIN, _CLIENT_CIPHERTEXT_TYPES
        )
        return cls(
            session_id=fields["session_id"],  # type: ignore[arg-type]
            kem_ciphertext=fields["kem_ciphertext"],  # type: ignore[arg-type]
            client_finished=fields["client_finished"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class ServerFinished:
    session_id: bytes
    server_finished: bytes

    def validate_structure(self) -> None:
        _require_fixed_bytes(
            self.session_id, SESSION_ID_BYTES, "session id"
        )
        _require_fixed_bytes(
            self.server_finished,
            CONFIRMATION_BYTES,
            "server confirmation tag",
        )

    def encode(self) -> bytes:
        self.validate_structure()
        return _encode_message(
            SERVER_FINISHED_DOMAIN,
            {
                "session_id": self.session_id,
                "server_finished": self.server_finished,
            },
        )

    @classmethod
    def decode(cls, blob: bytes) -> ServerFinished:
        fields = _decode_message(
            blob, SERVER_FINISHED_DOMAIN, _SERVER_FINISHED_TYPES
        )
        return cls(
            session_id=fields["session_id"],  # type: ignore[arg-type]
            server_finished=fields["server_finished"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class SessionKeys:
    """Four domain-separated session keys plus the transcript hash."""

    client_to_server: bytes = field(repr=False)
    server_to_client: bytes = field(repr=False)
    client_confirmation: bytes = field(repr=False)
    server_confirmation: bytes = field(repr=False)
    transcript_hash: bytes

    def __repr__(self) -> str:
        return (
            "SessionKeys("
            f"transcript_hash={self.transcript_hash.hex()}, "
            "keys=<redacted>)"
        )


def compute_transcript_hash(
    client_hello_bytes: bytes,
    server_key_exchange_bytes: bytes,
    kem_ciphertext: bytes,
) -> bytes:
    """SHA-256 over the exact transmitted canonical handshake messages."""

    transcript = _encode_message(
        TRANSCRIPT_DOMAIN,
        {
            "client_hello": client_hello_bytes,
            "server_key_exchange": server_key_exchange_bytes,
            "kem_ciphertext": kem_ciphertext,
        },
    )
    return sha256(transcript)


def derive_session_keys(
    shared_secret: bytes, transcript_hash: bytes
) -> SessionKeys:
    """HKDF-SHA256 with transcript-hash salt and distinct context labels."""

    if len(shared_secret) != SHARED_SECRET_BYTES:
        raise ProtocolRejection(
            Reason.CRYPTO_FAILURE, "unexpected shared-secret length"
        )
    if len(transcript_hash) != 32:
        raise ProtocolRejection(
            Reason.CRYPTO_FAILURE, "unexpected transcript-hash length"
        )

    def derive(label: bytes) -> bytes:
        return hkdf_sha256(
            ikm=shared_secret,
            salt=transcript_hash,
            info=KDF_INFO_PREFIX + label,
            length=32,
        )

    return SessionKeys(
        client_to_server=derive(b"c2s-traffic"),
        server_to_client=derive(b"s2c-traffic"),
        client_confirmation=derive(b"client-confirmation"),
        server_confirmation=derive(b"server-confirmation"),
        transcript_hash=transcript_hash,
    )


def client_finished_tag(key: bytes, transcript_hash: bytes) -> bytes:
    return hmac_sha256(
        key=key, message=CLIENT_FINISHED_LABEL + transcript_hash
    )


def server_finished_tag(key: bytes, transcript_hash: bytes) -> bytes:
    return hmac_sha256(
        key=key, message=SERVER_FINISHED_LABEL + transcript_hash
    )


@dataclass
class _ClientSession:
    hello_bytes: bytes
    session_id: bytes
    client_nonce: bytes
    expected_server_id: str
    resource: str
    offered_kem: str
    offered_sig: str
    protocol_version: int
    deadline: int
    keys: SessionKeys | None = None
    transcript_hash: bytes | None = None
    client_finished: bytes | None = None


@dataclass
class _ServerSession:
    hello_bytes: bytes
    signed_bytes: bytes
    session_id: bytes
    client_nonce: bytes
    expected_server_id: str
    resource: str
    kem_algorithm: str
    sig_algorithm: str
    protocol_version: int
    kem_keypair: KemKeyPair | None
    not_before: int
    not_after: int
    epoch: int


class Client:
    """Fail-closed E11 client with a locally pinned trust store."""

    def __init__(
        self,
        *,
        trust_store: TrustStore,
        policy: ProtocolPolicy | None = None,
        clock: Clock | None = None,
        encapsulator: Callable[[bytes], EncapsulationResult] = encapsulate,
        session_id_factory: Callable[[], bytes] | None = None,
        nonce_factory: Callable[[], bytes] | None = None,
    ) -> None:
        if not isinstance(trust_store, TrustStore):
            raise TypeError("trust_store must be a TrustStore")
        if not callable(encapsulator):
            raise TypeError("encapsulator must be callable")
        self._trust = trust_store
        self._policy = policy if policy is not None else ProtocolPolicy()
        self._clock = clock if clock is not None else SystemClock()
        self._encapsulate = encapsulator
        self._session_id_factory = (
            session_id_factory
            if session_id_factory is not None
            else lambda: os.urandom(SESSION_ID_BYTES)
        )
        self._nonce_factory = (
            nonce_factory
            if nonce_factory is not None
            else lambda: os.urandom(CLIENT_NONCE_BYTES)
        )
        self._session: _ClientSession | None = None
        self.encapsulation_calls = 0

    @property
    def has_pending_session(self) -> bool:
        return self._session is not None

    def _fresh_bytes(self, factory: Callable[[], bytes], what: str) -> bytes:
        value = factory()
        if not isinstance(value, bytes) or len(value) != 32:
            raise ProtocolRejection(
                Reason.CRYPTO_FAILURE, f"{what} factory returned invalid data"
            )
        return value

    def create_client_hello(
        self, *, expected_server_id: str, resource: str
    ) -> bytes:
        if self._session is not None:
            raise ProtocolRejection(
                Reason.SESSION_REUSED,
                "client already has an outstanding handshake",
            )
        if not is_valid_server_id(expected_server_id):
            raise ProtocolRejection(
                Reason.MALFORMED_STRUCTURE, "invalid expected server id"
            )
        if not is_valid_resource(resource):
            raise ProtocolRejection(
                Reason.MALFORMED_STRUCTURE, "invalid requested resource"
            )

        session_id = self._fresh_bytes(
            self._session_id_factory, "session id"
        )
        client_nonce = self._fresh_bytes(
            self._nonce_factory, "client nonce"
        )
        hello = ClientHello(
            session_id=session_id,
            client_nonce=client_nonce,
            expected_server_id=expected_server_id,
            offered_kem=self._policy.kem_algorithm,
            offered_sig=self._policy.signature_algorithm,
            requested_resource=resource,
            protocol_version=self._policy.protocol_version,
        )
        hello_bytes = hello.encode()
        self._session = _ClientSession(
            hello_bytes=hello_bytes,
            session_id=session_id,
            client_nonce=client_nonce,
            expected_server_id=expected_server_id,
            resource=resource,
            offered_kem=self._policy.kem_algorithm,
            offered_sig=self._policy.signature_algorithm,
            protocol_version=self._policy.protocol_version,
            deadline=self._clock.now()
            + self._policy.handshake_timeout_seconds,
        )
        return hello_bytes

    # -- Overridable validation checks -------------------------------------
    # The reference protocol enables every check below. The P3/P4 naive
    # negative control lives in ``experiments/`` and overrides individual
    # checks on a subclass; no insecure switch exists in this module.

    def _pinned_key_for(self, session: _ClientSession) -> PinnedKey:
        return self._trust.lookup(session.expected_server_id)

    def _verify_package_signature(
        self, pinned: PinnedKey, signed: SignedKeyPackage
    ) -> None:
        if not verify_key_package_signature(pinned.public_key, signed):
            raise ProtocolRejection(
                Reason.SIGNATURE_INVALID,
                "key-package signature verification failed",
            )

    def _check_identity(
        self, package: KeyPackage, session: _ClientSession
    ) -> None:
        if package.server_id != session.expected_server_id:
            raise ProtocolRejection(
                Reason.IDENTITY_MISMATCH,
                f"package server {package.server_id!r} does not match "
                "the requested identity",
            )

    def _check_signing_key_id(
        self, package: KeyPackage, pinned: PinnedKey
    ) -> None:
        if not constant_time_equal(package.signing_key_id, pinned.key_id):
            raise ProtocolRejection(
                Reason.SIGNING_KEY_ID_MISMATCH,
                "package signing-key id does not match the pinned key",
            )

    def _check_version(
        self, package: KeyPackage, session: _ClientSession
    ) -> None:
        self._policy.check_version(package.protocol_version)
        if package.protocol_version != session.protocol_version:
            raise ProtocolRejection(
                Reason.PROTOCOL_VERSION_MISMATCH,
                "package version differs from the client hello",
            )

    def _check_suite(
        self, package: KeyPackage, session: _ClientSession
    ) -> None:
        self._policy.check_suite(
            package.kem_algorithm, package.sig_algorithm
        )
        if (
            package.kem_algorithm != session.offered_kem
            or package.sig_algorithm != session.offered_sig
        ):
            raise ProtocolRejection(
                Reason.SUITE_NOT_ALLOWED,
                "package suite differs from the negotiated offer",
            )

    def _check_kem_public_key(self, package: KeyPackage) -> None:
        if len(package.kem_public_key) != KEM_PUBLIC_KEY_BYTES:
            raise ProtocolRejection(
                Reason.KEM_KEY_LENGTH,
                "ML-KEM public key has the wrong length",
            )
        try:
            parse_kem_public_key(package.kem_public_key)
        except CryptoError as exc:
            raise ProtocolRejection(
                Reason.KEM_KEY_INVALID,
                "ML-KEM public key is not parseable",
            ) from exc

    def _check_key_id(self, package: KeyPackage) -> None:
        if not constant_time_equal(
            package.key_id, kem_key_id(package.kem_public_key)
        ):
            raise ProtocolRejection(
                Reason.KEY_ID_MISMATCH,
                "ML-KEM key id does not match the public key",
            )

    def _check_validity(self, package: KeyPackage) -> None:
        self._policy.check_validity(
            package.not_before,
            package.not_after,
            self._clock.now(),
        )

    def _check_session_binding(
        self, package: KeyPackage, session: _ClientSession
    ) -> None:
        if package.session_id != session.session_id:
            raise ProtocolRejection(
                Reason.SESSION_MISMATCH,
                "package session id differs from the client hello",
            )
        if package.client_nonce != session.client_nonce:
            raise ProtocolRejection(
                Reason.NONCE_MISMATCH,
                "package client nonce differs from the client hello",
            )
        if package.resource != session.resource:
            raise ProtocolRejection(
                Reason.RESOURCE_MISMATCH,
                "package resource differs from the request",
            )

    def _check_epoch(self, package: KeyPackage) -> None:
        self._policy.check_epoch(package.epoch)

    def receive_server_key_package(self, message: bytes) -> bytes:
        """Validate the signed package, then encapsulate.

        Returns the canonical client ciphertext message. The encapsulation
        counter is incremented only after every validation has succeeded.
        """

        session = self._session
        if session is None:
            raise ProtocolRejection(
                Reason.NO_PENDING_SESSION, "no outstanding client hello"
            )
        if session.keys is not None:
            raise ProtocolRejection(
                Reason.NO_PENDING_SESSION,
                "client already processed a key package",
            )
        if self._clock.now() > session.deadline:
            self._session = None
            raise ProtocolRejection(
                Reason.SESSION_EXPIRED, "client handshake timed out"
            )

        try:
            signed = SignedKeyPackage.decode(message)
            package = signed.package()

            pinned = self._pinned_key_for(session)
            self._verify_package_signature(pinned, signed)
            self._check_identity(package, session)
            self._check_signing_key_id(package, pinned)
            self._check_version(package, session)
            self._check_suite(package, session)
            self._check_kem_public_key(package)
            self._check_key_id(package)
            self._check_validity(package)
            self._check_session_binding(package, session)
            self._check_epoch(package)

            # Every check passed: this is the first encapsulation attempt.
            self.encapsulation_calls += 1
            result = self._encapsulate(package.kem_public_key)
            if not isinstance(result, EncapsulationResult):
                raise ProtocolRejection(
                    Reason.CRYPTO_FAILURE,
                    "encapsulator returned an invalid result",
                )

            transcript_hash = compute_transcript_hash(
                session.hello_bytes, message, result.ciphertext
            )
            keys = derive_session_keys(
                result.shared_secret, transcript_hash
            )
            client_finished = client_finished_tag(
                keys.client_confirmation, transcript_hash
            )

            session.keys = keys
            session.transcript_hash = transcript_hash
            session.client_finished = client_finished
            session.deadline = min(session.deadline, package.not_after)

            return ClientKemCiphertext(
                session_id=session.session_id,
                kem_ciphertext=result.ciphertext,
                client_finished=client_finished,
            ).encode()
        except BaseException:
            self._session = None
            raise

    def receive_server_finished(self, message: bytes) -> SessionKeys:
        session = self._session
        if session is None or session.keys is None:
            raise ProtocolRejection(
                Reason.NO_PENDING_SESSION,
                "no handshake awaiting server confirmation",
            )

        try:
            if self._clock.now() > session.deadline:
                raise ProtocolRejection(
                    Reason.SESSION_EXPIRED, "handshake timed out"
                )
            finished = ServerFinished.decode(message)
            finished.validate_structure()
            if finished.session_id != session.session_id:
                raise ProtocolRejection(
                    Reason.SESSION_MISMATCH,
                    "server confirmation is for another session",
                )
            expected = server_finished_tag(
                session.keys.server_confirmation,
                session.transcript_hash,
            )
            if not constant_time_equal(
                finished.server_finished, expected
            ):
                raise ProtocolRejection(
                    Reason.CONFIRMATION_FAILED,
                    "server key confirmation failed",
                )
            keys = session.keys
            self._session = None
            return keys
        except BaseException:
            self._session = None
            raise

    def expire_pending(self) -> bool:
        if (
            self._session is not None
            and self._clock.now() > self._session.deadline
        ):
            self._session = None
            return True
        return False

    def abort(self) -> bool:
        had_session = self._session is not None
        self._session = None
        return had_session


@dataclass(frozen=True)
class ServerHandshakeResult:
    keys: SessionKeys
    server_finished_message: bytes = field(repr=False)
    client_finished_verified: bool = True

    def __repr__(self) -> str:
        return (
            "ServerHandshakeResult("
            f"transcript_hash={self.keys.transcript_hash.hex()}, "
            f"server_finished_message=<{len(self.server_finished_message)} "
            "bytes>, "
            f"client_finished_verified={self.client_finished_verified})"
        )


class Server:
    """E11 server holding ephemeral ML-KEM state per handshake."""

    def __init__(
        self,
        *,
        server_id: str,
        signing_keypair: SigKeyPair,
        policy: ProtocolPolicy | None = None,
        clock: Clock | None = None,
        epoch: int = 0,
        package_lifetime_seconds: int = 60,
        kem_keypair_factory: Callable[[], KemKeyPair] | None = None,
    ) -> None:
        if not is_valid_server_id(server_id):
            raise ValueError("invalid server id")
        if not isinstance(signing_keypair, SigKeyPair):
            raise TypeError("signing_keypair must be a SigKeyPair")
        if (
            not isinstance(epoch, int)
            or isinstance(epoch, bool)
            or epoch < 0
        ):
            raise ValueError("epoch must be a non-negative integer")
        if (
            not isinstance(package_lifetime_seconds, int)
            or isinstance(package_lifetime_seconds, bool)
            or package_lifetime_seconds < 1
        ):
            raise ValueError("package_lifetime_seconds must be positive")

        self._server_id = server_id
        self._signing_keypair = signing_keypair
        self._signing_key_id = signature_key_id(
            signing_keypair.public_key
        )
        self._policy = policy if policy is not None else ProtocolPolicy()
        if (
            package_lifetime_seconds
            > self._policy.max_package_lifetime_seconds
        ):
            raise ValueError(
                "package_lifetime_seconds exceeds the client policy maximum"
            )
        self._clock = clock if clock is not None else SystemClock()
        self._epoch = epoch
        self._package_lifetime_seconds = package_lifetime_seconds
        self._kem_keypair_factory = (
            kem_keypair_factory
            if kem_keypair_factory is not None
            else generate_kem_keypair
        )
        self._pending: dict[bytes, _ServerSession] = {}
        self._consumed: set[bytes] = set()

    @property
    def server_id(self) -> str:
        return self._server_id

    @property
    def pending_sessions(self) -> int:
        return len(self._pending)

    def receive_client_hello(self, message: bytes) -> bytes:
        hello = ClientHello.decode(message)
        hello.validate_structure()

        if hello.expected_server_id != self._server_id:
            raise ProtocolRejection(
                Reason.IDENTITY_MISMATCH,
                "client hello targets a different server identity",
            )
        self._policy.check_version(hello.protocol_version)
        self._policy.check_suite(
            hello.offered_kem, hello.offered_sig
        )

        if (
            hello.session_id in self._pending
            or hello.session_id in self._consumed
        ):
            raise ProtocolRejection(
                Reason.SESSION_REUSED,
                "session id is already active or consumed",
            )

        kem_keypair = self._kem_keypair_factory()
        if not isinstance(kem_keypair, KemKeyPair):
            raise ProtocolRejection(
                Reason.CRYPTO_FAILURE,
                "KEM key-pair factory returned an invalid object",
            )

        now = self._clock.now()
        not_before = now
        not_after = now + self._package_lifetime_seconds
        package = KeyPackage(
            server_id=self._server_id,
            signing_key_id=self._signing_key_id,
            session_id=hello.session_id,
            client_nonce=hello.client_nonce,
            resource=hello.requested_resource,
            protocol_version=hello.protocol_version,
            kem_algorithm=self._policy.kem_algorithm,
            sig_algorithm=self._policy.signature_algorithm,
            kem_public_key=kem_keypair.public_key,
            key_id=kem_key_id(kem_keypair.public_key),
            not_before=not_before,
            not_after=not_after,
            epoch=self._epoch,
        )
        signed = sign_key_package(self._signing_keypair, package)
        signed_bytes = signed.encode()

        self._pending[hello.session_id] = _ServerSession(
            hello_bytes=message,
            signed_bytes=signed_bytes,
            session_id=hello.session_id,
            client_nonce=hello.client_nonce,
            expected_server_id=hello.expected_server_id,
            resource=hello.requested_resource,
            kem_algorithm=hello.offered_kem,
            sig_algorithm=hello.offered_sig,
            protocol_version=hello.protocol_version,
            kem_keypair=kem_keypair,
            not_before=not_before,
            not_after=not_after,
            epoch=self._epoch,
        )
        return signed_bytes

    def receive_client_ciphertext(
        self, message: bytes
    ) -> ServerHandshakeResult:
        # Locate the pending session before validating the rest of the message
        # so that a malformed or failed message cannot be retried.
        fields = _decode_message(
            message, CLIENT_CIPHERTEXT_DOMAIN, _CLIENT_CIPHERTEXT_TYPES
        )
        session_id = fields["session_id"]  # type: ignore[assignment]

        state = self._pending.pop(session_id, None)
        if state is None:
            if session_id in self._consumed:
                raise ProtocolRejection(
                    Reason.SESSION_CONSUMED,
                    "session state has already been consumed",
                )
            raise ProtocolRejection(
                Reason.NO_PENDING_SESSION,
                "no pending session for this ciphertext",
            )

        # Single use: consumed before any structure or confirmation check.
        self._consumed.add(session_id)

        try:
            ciphertext_message = ClientKemCiphertext(
                session_id=session_id,
                kem_ciphertext=fields["kem_ciphertext"],  # type: ignore[arg-type]
                client_finished=fields["client_finished"],  # type: ignore[arg-type]
            )
            ciphertext_message.validate_structure()

            if self._clock.now() > state.not_after:
                raise ProtocolRejection(
                    Reason.SESSION_EXPIRED,
                    "pending session validity has expired",
                )

            try:
                shared_secret = decapsulate(
                    state.kem_keypair,  # type: ignore[arg-type]
                    ciphertext_message.kem_ciphertext,
                )
            except CryptoError as exc:
                raise ProtocolRejection(
                    Reason.CIPHERTEXT_INVALID,
                    "ML-KEM decapsulation rejected the ciphertext",
                ) from exc

            transcript_hash = compute_transcript_hash(
                state.hello_bytes,
                state.signed_bytes,
                ciphertext_message.kem_ciphertext,
            )
            keys = derive_session_keys(shared_secret, transcript_hash)

            expected_client_finished = client_finished_tag(
                keys.client_confirmation, transcript_hash
            )
            if not constant_time_equal(
                expected_client_finished,
                ciphertext_message.client_finished,
            ):
                # Deliberately indistinguishable from any other
                # confirmation failure: do not disclose whether ML-KEM
                # decapsulation produced an implicit-rejection value.
                raise ProtocolRejection(
                    Reason.CONFIRMATION_FAILED,
                    "client key confirmation failed",
                )

            server_finished = server_finished_tag(
                keys.server_confirmation, transcript_hash
            )
            response = ServerFinished(
                session_id=state.session_id,
                server_finished=server_finished,
            ).encode()
            return ServerHandshakeResult(
                keys=keys,
                server_finished_message=response,
                client_finished_verified=True,
            )
        finally:
            # Drop the ephemeral private key reference on every path.
            state.kem_keypair = None

    def expire_pending(self) -> int:
        now = self._clock.now()
        expired = [
            session_id
            for session_id, state in self._pending.items()
            if now > state.not_after
        ]
        for session_id in expired:
            self._pending.pop(session_id, None)
            self._consumed.add(session_id)
        return len(expired)

    def abort(self, session_id: bytes) -> bool:
        state = self._pending.pop(session_id, None)
        if state is None:
            return False
        state.kem_keypair = None
        self._consumed.add(session_id)
        return True
