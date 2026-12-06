"""Generate P2 evidence for the protected E11 handshake.

The run uses a frozen clock and deterministic *test-only* keys, identifiers and
KEM seeds so all outcomes are reproducible. ML-DSA signatures are randomized by
the installed library, so the public transcript hash varies between runs. The
output contains only public transcript hashes, reason codes, counters and
booleans. It never contains private keys, seeds, shared secrets, session keys or
confirmation tags.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
SRC_DIR = REPO_ROOT / "src"

for path in (SRC_DIR, SCRIPT_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from e11_fixtures import (  # noqa: E402
    DEFAULT_RESOURCE,
    FROZEN_NOW,
    SERVER_A_ID,
    SERVER_B_ID,
    server_a_signing_keypair,
    trust_store_mapping,
)
from qpriv_zta.clock import FrozenClock  # noqa: E402
from qpriv_zta.crypto import (  # noqa: E402
    constant_time_equal,
    generate_kem_keypair,
)
from qpriv_zta.errors import ProtocolRejection  # noqa: E402
from qpriv_zta.handshake import (  # noqa: E402
    Client,
    ClientHello,
    ClientKemCiphertext,
    Server,
    ServerFinished,
)
from qpriv_zta.keypackage import (  # noqa: E402
    KeyPackage,
    SignedKeyPackage,
    sign_key_package,
)
from qpriv_zta.policy import ProtocolPolicy  # noqa: E402
from qpriv_zta.trust import TrustStore  # noqa: E402

OUTPUT_PATH = SCRIPT_DIR / "P2_evidence.json"
SESSION_ID = bytes(range(32))
CLIENT_NONCE = bytes(reversed(range(32)))
KEM_SEED = b"\x11" * 64


def _client(clock: FrozenClock, trust: TrustStore, policy=None) -> Client:
    return Client(
        trust_store=trust,
        clock=clock,
        policy=policy if policy is not None else ProtocolPolicy(),
        session_id_factory=lambda: SESSION_ID,
        nonce_factory=lambda: CLIENT_NONCE,
    )


def _server(clock: FrozenClock) -> Server:
    return Server(
        server_id=SERVER_A_ID,
        signing_keypair=server_a_signing_keypair(),
        clock=clock,
        kem_keypair_factory=lambda: generate_kem_keypair(KEM_SEED),
    )


def _setup(*, policy=None, expected_server_id: str = SERVER_A_ID):
    clock = FrozenClock(FROZEN_NOW)
    trust = TrustStore(trust_store_mapping())
    client = _client(clock, trust, policy)
    server = _server(clock)
    hello = client.create_client_hello(
        expected_server_id=expected_server_id, resource=DEFAULT_RESOURCE
    )
    envelope = server.receive_client_hello(hello)
    return clock, trust, client, server, hello, envelope


def _resign(envelope: bytes, keypair, **changes) -> bytes:
    fields = SignedKeyPackage.decode(envelope).package().to_fields()
    fields.update(changes)
    return sign_key_package(keypair, KeyPackage.from_fields(fields)).encode()


def _attempt(client: Client, envelope: bytes) -> dict[str, object]:
    before = client.encapsulation_calls
    try:
        client.receive_server_key_package(envelope)
    except ProtocolRejection as exc:
        return {
            "rejected": True,
            "reason": exc.reason,
            "encapsulation_calls": client.encapsulation_calls,
            "encapsulation_delta": client.encapsulation_calls - before,
            "client_pending_after": client.has_pending_session,
        }
    return {
        "rejected": False,
        "reason": None,
        "encapsulation_calls": client.encapsulation_calls,
        "encapsulation_delta": client.encapsulation_calls - before,
        "client_pending_after": client.has_pending_session,
    }


def _rejection(
    case: str,
    reason: str,
    *,
    mutate=None,
    advance: int = 0,
    policy=None,
    expected_server_id: str = SERVER_A_ID,
) -> dict[str, object]:
    clock, trust, client, server, hello, envelope = _setup(
        policy=policy, expected_server_id=expected_server_id
    )
    original_session_id = ClientHello.decode(hello).session_id
    if mutate is not None:
        envelope = mutate(envelope, server)
    if advance:
        clock.advance(advance)

    record = _attempt(client, envelope)
    record["case"] = case
    record["expected_reason"] = reason
    record["matches_expected"] = record["reason"] == reason
    record["server_pending_before_abort"] = server.pending_sessions
    server.abort(original_session_id)
    record["server_pending_after_abort"] = server.pending_sessions
    return record


def _legitimate() -> dict[str, object]:
    clock, trust, client, server, hello, envelope = _setup()
    client_message = client.receive_server_key_package(envelope)
    result = server.receive_client_ciphertext(client_message)
    keys = client.receive_server_finished(result.server_finished_message)

    derived = {
        "client_to_server": keys.client_to_server,
        "server_to_client": keys.server_to_client,
        "client_confirmation": keys.client_confirmation,
        "server_confirmation": keys.server_confirmation,
    }
    server_derived = {
        "client_to_server": result.keys.client_to_server,
        "server_to_client": result.keys.server_to_client,
        "client_confirmation": result.keys.client_confirmation,
        "server_confirmation": result.keys.server_confirmation,
    }

    return {
        "accepted": True,
        "transcript_hash_hex": keys.transcript_hash.hex(),
        "transcript_hash_match": constant_time_equal(
            keys.transcript_hash, result.keys.transcript_hash
        ),
        "derived_key_equality": {
            name: constant_time_equal(derived[name], server_derived[name])
            for name in derived
        },
        "derived_key_lengths": {
            name: len(value) for name, value in derived.items()
        },
        "distinct_derived_keys": len(set(derived.values())) == len(derived),
        "client_finished_verified": result.client_finished_verified,
        "client_accepted_server_finished": True,
        "encapsulation_calls": client.encapsulation_calls,
        "client_pending_after_success": client.has_pending_session,
        "server_pending_after_success": server.pending_sessions,
        "trust_store_server_ids": list(trust.server_ids),
    }


def _confirmation_evidence() -> dict[str, object]:
    # Tampered client confirmation tag.
    clock, trust, client, server, hello, envelope = _setup()
    client_message = client.receive_server_key_package(envelope)
    parsed = ClientKemCiphertext.decode(client_message)
    tag = bytearray(parsed.client_finished)
    tag[0] ^= 0x01
    tampered_tag = ClientKemCiphertext(
        session_id=parsed.session_id,
        kem_ciphertext=parsed.kem_ciphertext,
        client_finished=bytes(tag),
    ).encode()
    try:
        server.receive_client_ciphertext(tampered_tag)
        client_tag_reason = None
    except ProtocolRejection as exc:
        client_tag_reason = exc.reason
    pending_after_client_tag = server.pending_sessions
    try:
        server.receive_client_ciphertext(tampered_tag)
        replay_reason = None
    except ProtocolRejection as exc:
        replay_reason = exc.reason
    client.abort()

    # Tampered ML-KEM ciphertext with the original confirmation tag.
    clock, trust, client, server, hello, envelope = _setup()
    client_message = client.receive_server_key_package(envelope)
    parsed = ClientKemCiphertext.decode(client_message)
    ciphertext = bytearray(parsed.kem_ciphertext)
    ciphertext[0] ^= 0x01
    tampered_ct = ClientKemCiphertext(
        session_id=parsed.session_id,
        kem_ciphertext=bytes(ciphertext),
        client_finished=parsed.client_finished,
    ).encode()
    try:
        server.receive_client_ciphertext(tampered_ct)
        ciphertext_reason = None
    except ProtocolRejection as exc:
        ciphertext_reason = exc.reason
    pending_after_ciphertext = server.pending_sessions
    client.abort()

    # Tampered server confirmation tag.
    clock, trust, client, server, hello, envelope = _setup()
    client_message = client.receive_server_key_package(envelope)
    result = server.receive_client_ciphertext(client_message)
    finished = ServerFinished.decode(result.server_finished_message)
    server_tag = bytearray(finished.server_finished)
    server_tag[0] ^= 0x01
    tampered_finished = ServerFinished(
        session_id=finished.session_id,
        server_finished=bytes(server_tag),
    ).encode()
    try:
        client.receive_server_finished(tampered_finished)
        server_tag_reason = None
    except ProtocolRejection as exc:
        server_tag_reason = exc.reason

    return {
        "tampered_client_confirmation": {
            "rejected": client_tag_reason is not None,
            "reason": client_tag_reason,
            "server_pending_after_failure": pending_after_client_tag,
            "replay_reason": replay_reason,
        },
        "tampered_kem_ciphertext": {
            "rejected": ciphertext_reason is not None,
            "reason": ciphertext_reason,
            "server_pending_after_failure": pending_after_ciphertext,
        },
        "tampered_server_confirmation": {
            "rejected": server_tag_reason is not None,
            "reason": server_tag_reason,
            "client_pending_after_failure": client.has_pending_session,
        },
    }


def _cleanup_evidence() -> dict[str, object]:
    # Success path.
    clock, trust, client, server, hello, envelope = _setup()
    client_message = client.receive_server_key_package(envelope)
    result = server.receive_client_ciphertext(client_message)
    client.receive_server_finished(result.server_finished_message)
    success = {
        "client_pending": client.has_pending_session,
        "server_pending": server.pending_sessions,
    }

    # Client-side timeout after receiving a valid package.
    clock, trust, client, server, hello, envelope = _setup()
    client.receive_server_key_package(envelope)
    clock.advance(61)
    client_expired = client.expire_pending()
    client_timeout = {
        "client_expired_reported": client_expired,
        "client_pending": client.has_pending_session,
    }

    # Server-side timeout of a pending session.
    clock, trust, client, server, hello, envelope = _setup()
    client_message = client.receive_server_key_package(envelope)
    clock.advance(61)
    try:
        server.receive_client_ciphertext(client_message)
        timeout_reason = None
    except ProtocolRejection as exc:
        timeout_reason = exc.reason
    server_timeout = {
        "reason": timeout_reason,
        "server_pending_after_timeout": server.pending_sessions,
    }

    # Explicit expiry sweep.
    clock, trust, client, server, hello, envelope = _setup()
    clock.advance(61)
    expired_count = server.expire_pending()
    sweep = {
        "expired_sessions": expired_count,
        "server_pending_after_sweep": server.pending_sessions,
    }
    client.abort()

    return {
        "success_path": success,
        "client_timeout": client_timeout,
        "server_timeout": server_timeout,
        "expire_pending_sweep": sweep,
    }


def main() -> None:
    legitimate = _legitimate()

    rejections = [
        _rejection(
            "wrong_session_id",
            "session_mismatch",
            mutate=lambda env, srv: _resign(
                env, srv._signing_keypair, session_id=b"\x42" * 32
            ),
        ),
        _rejection(
            "wrong_client_nonce",
            "nonce_mismatch",
            mutate=lambda env, srv: _resign(
                env, srv._signing_keypair, client_nonce=b"\x43" * 32
            ),
        ),
        _rejection(
            "wrong_resource",
            "resource_mismatch",
            mutate=lambda env, srv: _resign(
                env, srv._signing_keypair, resource="resource:other"
            ),
        ),
        _rejection(
            "identity_mismatch",
            "identity_mismatch",
            mutate=lambda env, srv: _resign(
                env, srv._signing_keypair, server_id=SERVER_B_ID
            ),
        ),
        _rejection(
            "signature_tampered",
            "signature_invalid",
            mutate=lambda env, srv: _tamper_signature(env),
        ),
        _rejection(
            "kem_key_replaced_original_signature",
            "signature_invalid",
            mutate=lambda env, srv: _replace_kem_key(env),
        ),
        _rejection(
            "key_id_mismatch",
            "key_id_mismatch",
            mutate=lambda env, srv: _resign(
                env, srv._signing_keypair, key_id=b"\x99" * 32
            ),
        ),
        _rejection(
            "expired_package",
            "expired",
            advance=61,
        ),
        _rejection(
            "not_yet_valid_package",
            "not_yet_valid",
            mutate=lambda env, srv: _resign(
                env,
                srv._signing_keypair,
                not_before=FROZEN_NOW + 10,
                not_after=FROZEN_NOW + 70,
            ),
        ),
        _rejection(
            "epoch_not_allowed",
            "epoch_not_allowed",
            mutate=lambda env, srv: _resign(
                env, srv._signing_keypair, epoch=1
            ),
        ),
        _rejection(
            "suite_not_allowed",
            "suite_not_allowed",
            mutate=lambda env, srv: _resign(
                env, srv._signing_keypair, kem_algorithm="ML-KEM-1024"
            ),
        ),
        _rejection(
            "malformed_encoding",
            "malformed_encoding",
            mutate=lambda env, srv: b"not-a-canonical-package",
        ),
    ]

    # Unknown server identity is a special case: the victim client has an
    # outstanding hello for an identity that has no pin.
    clock = FrozenClock(FROZEN_NOW)
    trust = TrustStore(trust_store_mapping())
    _, _, _, server, _, envelope = _setup()
    victim = _client(clock, trust)
    victim.create_client_hello(
        expected_server_id="server-unknown", resource=DEFAULT_RESOURCE
    )
    unknown_server = _attempt(victim, envelope)
    unknown_server["case"] = "unknown_server_identity"
    unknown_server["expected_reason"] = "unknown_server"
    unknown_server["matches_expected"] = (
        unknown_server["reason"] == "unknown_server"
    )
    server.abort(SESSION_ID)

    evidence = {
        "phase": "P2",
        "clock": f"FrozenClock({FROZEN_NOW})",
        "legitimate_handshake": legitimate,
        "rejections": rejections + [unknown_server],
        "confirmation": _confirmation_evidence(),
        "cleanup": _cleanup_evidence(),
        "notes": [
            "No private keys, seeds, shared secrets, session keys or "
            "confirmation tags are recorded.",
            "The transcript hash is over public handshake bytes.",
            "Attack simulations T1-T10 belong to P3 and are not run here.",
        ],
    }

    OUTPUT_PATH.write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {OUTPUT_PATH}")
    all_rejections_ok = all(
        item.get("rejected") and item.get("matches_expected")
        for item in evidence["rejections"]
    )
    print(
        "legitimate accepted:",
        legitimate["accepted"],
        "| rejections as expected:",
        all_rejections_ok,
        "| rejection count:",
        len(evidence["rejections"]),
    )


def _tamper_signature(envelope: bytes) -> bytes:
    signed = SignedKeyPackage.decode(envelope)
    signature = bytearray(signed.signature)
    signature[0] ^= 0x01
    return SignedKeyPackage(
        package_bytes=signed.package_bytes, signature=bytes(signature)
    ).encode()


def _replace_kem_key(envelope: bytes) -> bytes:
    signed = SignedKeyPackage.decode(envelope)
    replacement = generate_kem_keypair(b"\x22" * 64)
    package = KeyPackage.from_fields(
        {
            **signed.package().to_fields(),
            "kem_public_key": replacement.public_key,
        }
    )
    return SignedKeyPackage(
        package_bytes=package.encode(), signature=signed.signature
    ).encode()


if __name__ == "__main__":
    main()
