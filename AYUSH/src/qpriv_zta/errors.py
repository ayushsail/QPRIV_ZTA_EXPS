"""Rejection reasons and the exception type used by the E11 protocol.

Every fail-closed check raises :class:`ProtocolRejection` with a stable
machine-readable ``reason``. P3 can therefore assert *which* validation failed
instead of treating every rejection as a generic failure.
"""

from __future__ import annotations

from enum import StrEnum


class Reason(StrEnum):
    # Encoding / structure
    MALFORMED_ENCODING = "malformed_encoding"
    FIELD_SET_MISMATCH = "field_set_mismatch"
    FIELD_TYPE_MISMATCH = "field_type_mismatch"
    MALFORMED_STRUCTURE = "malformed_structure"
    INVALID_VALIDITY = "invalid_validity"

    # Trust
    UNKNOWN_SERVER = "unknown_server"
    TRUST_STORE_INVALID = "trust_store_invalid"
    SIGNING_KEY_ID_MISMATCH = "signing_key_id_mismatch"

    # Authentication
    SIGNATURE_INVALID = "signature_invalid"
    IDENTITY_MISMATCH = "identity_mismatch"

    # Negotiation
    PROTOCOL_VERSION_MISMATCH = "protocol_version_mismatch"
    SUITE_NOT_ALLOWED = "suite_not_allowed"
    EPOCH_NOT_ALLOWED = "epoch_not_allowed"

    # Key material
    KEM_KEY_LENGTH = "kem_key_length"
    KEM_KEY_INVALID = "kem_key_invalid"
    KEY_ID_MISMATCH = "key_id_mismatch"
    CIPHERTEXT_INVALID = "ciphertext_invalid"

    # Freshness / session binding
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    LIFETIME_EXCEEDED = "lifetime_exceeded"
    SESSION_MISMATCH = "session_mismatch"
    NONCE_MISMATCH = "nonce_mismatch"
    RESOURCE_MISMATCH = "resource_mismatch"

    # Session state
    NO_PENDING_SESSION = "no_pending_session"
    SESSION_CONSUMED = "session_consumed"
    SESSION_EXPIRED = "session_expired"
    SESSION_REUSED = "session_reused"

    # Key confirmation
    CONFIRMATION_FAILED = "confirmation_failed"

    # Local cryptographic failure (not an attacker-controlled rejection)
    CRYPTO_FAILURE = "crypto_failure"


class ProtocolRejection(Exception):
    """A fail-closed protocol rejection with a stable reason code.

    ``detail`` is diagnostic text and must never contain private keys, shared
    secrets or other secret material.
    """

    def __init__(self, reason: Reason | str, detail: str = "") -> None:
        self.reason = str(reason)
        self.detail = detail
        message = self.reason if not detail else f"{self.reason}: {detail}"
        super().__init__(message)
