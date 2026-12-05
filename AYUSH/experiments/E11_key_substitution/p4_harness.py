"""P4 negative-control comparison harness.

Every scenario runs the **same canonical attack payload** twice:

1. against the protected reference client/server from ``src/qpriv_zta``;
2. against an isolated ``NaiveControlClient`` / ``NaiveControlServer`` whose
   explicitly named protections are disabled.

The harness is in-process and byte-level, exactly like P3. It does not modify
``src/qpriv_zta``. Private keys, seeds, shared secrets, session keys and
confirmation tags are never written to the evidence; attacker decapsulation is
recorded only as booleans after an internal constant-time comparison.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import attacks
from e11_fixtures import (
    DEFAULT_RESOURCE,
    FROZEN_NOW,
    SERVER_A_ID,
    SERVER_B_ID,
    server_a_signing_keypair,
    server_b_signing_keypair,
)
from naive_control import (
    NaiveControlClient,
    NaiveControlConfig,
    NaiveControlServer,
    NaiveWeakness,
)
from qpriv_zta.clock import FrozenClock
from qpriv_zta.crypto import (
    constant_time_equal,
    decapsulate,
    generate_kem_keypair,
)
from qpriv_zta.errors import ProtocolRejection
from qpriv_zta.handshake import (
    ClientKemCiphertext,
    ServerFinished,
    compute_transcript_hash,
    derive_session_keys,
    server_finished_tag,
)
from qpriv_zta.policy import ProtocolPolicy
from qpriv_zta.trust import TrustStore

EXPERIMENT_DIR = Path(__file__).resolve().parent


def _weaknesses(*items: NaiveWeakness) -> NaiveControlConfig:
    return NaiveControlConfig(frozenset(items))


def _trust() -> TrustStore:
    return attacks.make_trust_store()


def _naive_client(
    clock: FrozenClock,
    trust: TrustStore,
    control: NaiveControlConfig,
    *,
    network_signing_key: bytes | None = None,
    session_id: bytes = attacks.SESSION_ID,
    nonce: bytes = attacks.CLIENT_NONCE,
) -> NaiveControlClient:
    return NaiveControlClient(
        control=control,
        network_signing_key=network_signing_key,
        trust_store=trust,
        clock=clock,
        policy=ProtocolPolicy(),
        session_id_factory=lambda: session_id,
        nonce_factory=lambda: nonce,
    )


def _naive_server(
    clock: FrozenClock,
    control: NaiveControlConfig,
    *,
    server_id: str = SERVER_A_ID,
    signing_keypair: Any = None,
    kem_seed: bytes = attacks.KEM_SEED,
) -> NaiveControlServer:
    if signing_keypair is None:
        signing_keypair = (
            server_a_signing_keypair()
            if server_id == SERVER_A_ID
            else server_b_signing_keypair()
        )
    return NaiveControlServer(
        control=control,
        server_id=server_id,
        signing_keypair=signing_keypair,
        clock=clock,
        package_lifetime_seconds=60,
        kem_keypair_factory=lambda: generate_kem_keypair(kem_seed),
    )


def attempt_package(client: Any, envelope: bytes) -> dict[str, Any]:
    before = client.encapsulation_calls
    try:
        message = client.receive_server_key_package(envelope)
    except ProtocolRejection as exc:
        return {
            "accepted": False,
            "reason": str(exc.reason),
            "encapsulation_calls": client.encapsulation_calls,
            "encapsulation_delta": client.encapsulation_calls - before,
            "client_message": None,
            "client_pending": client.has_pending_session,
        }
    return {
        "accepted": True,
        "reason": None,
        "encapsulation_calls": client.encapsulation_calls,
        "encapsulation_delta": client.encapsulation_calls - before,
        "client_message": message,
        "client_pending": client.has_pending_session,
    }


def attempt_server(server: Any, message: bytes) -> dict[str, Any]:
    try:
        result = server.receive_client_ciphertext(message)
    except ProtocolRejection as exc:
        return {
            "accepted": False,
            "reason": str(exc.reason),
            "server_pending": server.pending_sessions,
            "result": None,
        }
    return {
        "accepted": True,
        "reason": None,
        "server_pending": server.pending_sessions,
        "result": result,
    }


def attacker_complete(
    client: Any,
    hello: bytes,
    envelope: bytes,
    client_message: bytes,
    kem_keypair: Any,
) -> dict[str, Any]:
    """Decapsulate as the attacker and finish the client handshake.

    The comparison of attacker-derived keys with the client's session keys is
    performed in memory with constant-time equality. Only booleans are returned.
    """

    session = getattr(client, "_session", None)
    if session is None or session.keys is None:
        return {
            "attacker_decapsulation_succeeded": False,
            "attacker_keys_match_client": False,
            "client_accepted_server_finished": False,
            "attacker_session_established": False,
            "reason": "no_client_session_keys",
        }

    parsed = ClientKemCiphertext.decode(client_message)
    try:
        shared_secret = decapsulate(kem_keypair, parsed.kem_ciphertext)
    except Exception:  # noqa: BLE001 - evidence records failure, not details
        return {
            "attacker_decapsulation_succeeded": False,
            "attacker_keys_match_client": False,
            "client_accepted_server_finished": False,
            "attacker_session_established": False,
            "reason": "attacker_decapsulation_failed",
        }

    transcript_hash = compute_transcript_hash(
        hello, envelope, parsed.kem_ciphertext
    )
    attacker_keys = derive_session_keys(shared_secret, transcript_hash)
    client_keys = session.keys
    keys_match = all(
        constant_time_equal(left, right)
        for left, right in (
            (attacker_keys.client_to_server, client_keys.client_to_server),
            (attacker_keys.server_to_client, client_keys.server_to_client),
            (
                attacker_keys.client_confirmation,
                client_keys.client_confirmation,
            ),
            (
                attacker_keys.server_confirmation,
                client_keys.server_confirmation,
            ),
        )
    )

    finished = ServerFinished(
        session_id=parsed.session_id,
        server_finished=server_finished_tag(
            attacker_keys.server_confirmation, transcript_hash
        ),
    ).encode()
    try:
        client.receive_server_finished(finished)
    except ProtocolRejection as exc:
        return {
            "attacker_decapsulation_succeeded": True,
            "attacker_keys_match_client": keys_match,
            "client_accepted_server_finished": False,
            "attacker_session_established": False,
            "reason": str(exc.reason),
        }
    return {
        "attacker_decapsulation_succeeded": True,
        "attacker_keys_match_client": keys_match,
        "client_accepted_server_finished": True,
        "attacker_session_established": keys_match,
        "reason": None,
    }


def _cleanup_sources(
    sources: list[tuple[Any, bytes]],
) -> dict[str, Any]:
    aborted = 0
    for server, hello in sources:
        if server.abort(attacks.session_id_of(hello)):
            aborted += 1
    return {
        "source_server_sessions_aborted": aborted,
        "source_server_pending_after": sum(
            server.pending_sessions for server, _ in sources
        ),
    }


def compare_client_attack(
    *,
    test_id: str,
    attack: str,
    protection_tested: str,
    config_id: str,
    control: NaiveControlConfig,
    network_signing_key: bytes | None,
    expected_server_id: str,
    resource: str,
    session_id: bytes,
    nonce: bytes,
    tampered_envelope: bytes,
    expected_protected_reason: str,
    attacker_kem: Any = None,
    complete_attacker: bool = True,
    source_servers: list[tuple[Any, bytes]] | None = None,
    now: int = FROZEN_NOW,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    """Run the same tampered envelope against protected and naive clients."""

    clock = FrozenClock(now)
    trust = _trust()

    protected_client = attacks.make_client(
        clock, trust, session_id=session_id, nonce=nonce
    )
    protected_hello = protected_client.create_client_hello(
        expected_server_id=expected_server_id, resource=resource
    )
    protected_cleanup = {
        "client_pending_before": protected_client.has_pending_session,
    }
    protected_attempt = attempt_package(
        protected_client, tampered_envelope
    )
    protected_client.abort()
    protected_cleanup["client_pending_after"] = (
        protected_client.has_pending_session
    )

    naive_client = _naive_client(
        clock,
        trust,
        control,
        network_signing_key=network_signing_key,
        session_id=session_id,
        nonce=nonce,
    )
    naive_hello = naive_client.create_client_hello(
        expected_server_id=expected_server_id, resource=resource
    )
    naive_cleanup = {
        "client_pending_before": naive_client.has_pending_session,
    }
    naive_attempt = attempt_package(naive_client, tampered_envelope)

    attacker_result: dict[str, Any] | None = None
    if (
        naive_attempt["accepted"]
        and complete_attacker
        and attacker_kem is not None
    ):
        attacker_result = attacker_complete(
            naive_client,
            naive_hello,
            tampered_envelope,
            naive_attempt["client_message"],
            attacker_kem,
        )
    naive_client.abort()
    naive_cleanup["client_pending_after"] = (
        naive_client.has_pending_session
    )

    source_cleanup = _cleanup_sources(source_servers or [])

    protected_ok = (
        not protected_attempt["accepted"]
        and protected_attempt["reason"] == expected_protected_reason
        and protected_attempt["encapsulation_delta"] == 0
    )
    naive_ok = (
        naive_attempt["accepted"]
        and naive_attempt["encapsulation_delta"] == 1
    )
    if complete_attacker:
        naive_ok = (
            naive_ok
            and attacker_result is not None
            and attacker_result["attacker_session_established"]
        )

    return {
        "test_id": test_id,
        "attack": attack,
        "protection_tested": protection_tested,
        "config_id": config_id,
        "disabled_protections": sorted(
            item.value for item in control.disabled
        ),
        "same_payload_for_both": True,
        "payload_sha256": hashlib.sha256(tampered_envelope).hexdigest(),
        "naive": {
            "accepted": naive_attempt["accepted"],
            "actual_outcome": (
                "accepted" if naive_attempt["accepted"] else "rejected"
            ),
            "rejection_reason": naive_attempt["reason"],
            "encapsulation_invoked": (
                naive_attempt["encapsulation_delta"] > 0
            ),
            "encapsulation_delta": naive_attempt["encapsulation_delta"],
            "attacker_completion": attacker_result,
            "attacker_session_established": bool(
                attacker_result
                and attacker_result["attacker_session_established"]
            ),
            "cleanup": naive_cleanup,
            "status": "PASS" if naive_ok else "FAIL",
        },
        "protected": {
            "accepted": protected_attempt["accepted"],
            "actual_outcome": (
                "rejected"
                if not protected_attempt["accepted"]
                else "accepted"
            ),
            "rejection_reason": protected_attempt["reason"],
            "encapsulation_invoked": (
                protected_attempt["encapsulation_delta"] > 0
            ),
            "encapsulation_delta": protected_attempt["encapsulation_delta"],
            "attacker_session_established": False,
            "cleanup": protected_cleanup,
            "status": "PASS" if protected_ok else "FAIL",
        },
        "source_cleanup": source_cleanup,
        "notes": notes or [],
        "status": (
            "PASS" if protected_ok and naive_ok else "FAIL"
        ),
    }


def _run_source_comparison(
    *,
    test_id: str,
    attack: str,
    protection_tested: str,
    config_id: str,
    control: NaiveControlConfig,
    network_signing_key: bytes | None = None,
    server_id: str = SERVER_A_ID,
    resource: str = DEFAULT_RESOURCE,
    source_resource: str | None = None,
    source_session_id: bytes = attacks.SESSION_ID,
    source_nonce: bytes = attacks.CLIENT_NONCE,
    client_session_id: bytes | None = None,
    client_nonce: bytes | None = None,
    transform: Any,
    expected_protected_reason: str,
    attacker_kem: Any = None,
    complete_attacker: bool = True,
    source_now: int = FROZEN_NOW,
    now: int = FROZEN_NOW,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    source_clock = FrozenClock(source_now)
    trust = _trust()
    server = attacks.make_server(source_clock, server_id=server_id)
    source_client = attacks.make_client(
        source_clock,
        trust,
        session_id=source_session_id,
        nonce=source_nonce,
    )
    hello, envelope = attacks.start(
        source_client,
        server,
        resource=source_resource if source_resource is not None else resource,
    )
    tampered = transform(envelope)
    result = compare_client_attack(
        test_id=test_id,
        attack=attack,
        protection_tested=protection_tested,
        config_id=config_id,
        control=control,
        network_signing_key=network_signing_key,
        expected_server_id=server_id,
        resource=resource,
        session_id=client_session_id or source_session_id,
        nonce=client_nonce or source_nonce,
        tampered_envelope=tampered,
        expected_protected_reason=expected_protected_reason,
        attacker_kem=attacker_kem,
        complete_attacker=complete_attacker,
        source_servers=[(server, hello)],
        now=now,
        notes=notes,
    )
    source_client.abort()
    result["source_cleanup"]["source_client_pending_after"] = (
        source_client.has_pending_session
    )
    return result


# ---------------------------------------------------------------------------
# N1 — KEM public key not authenticated
# ---------------------------------------------------------------------------


def n1_t2_kem_key_flip() -> dict[str, Any]:
    control = _weaknesses(
        NaiveWeakness.SIGNATURE, NaiveWeakness.KEM_KEY_ID
    )
    return _run_source_comparison(
        test_id="T2",
        attack="replace one ML-KEM public-key byte, retain signature",
        protection_tested="signature binding and ML-KEM key-ID binding",
        config_id="N1b_signature_and_kem_key_id",
        control=control,
        transform=attacks.flip_kem_public_key,
        expected_protected_reason="signature_invalid",
        complete_attacker=False,
        notes=[
            "The flipped public key is still a parseable ML-KEM-768 key, but "
            "no private key exists for it in this test. The naive failure is "
            "acceptance and encapsulation to the substituted key; attacker "
            "decapsulation is therefore false and not claimed.",
        ],
    )


def n1_t3_attacker_kem_key() -> dict[str, Any]:
    attacker_kem, _ = attacks.attacker_material()
    control = _weaknesses(NaiveWeakness.SIGNATURE)
    return _run_source_comparison(
        test_id="T3",
        attack="attacker-generated ML-KEM-768 key with updated key ID",
        protection_tested="signed ML-KEM public key",
        config_id="N1a_signature_only",
        control=control,
        transform=lambda envelope: attacks.replace_kem_key(
            envelope,
            attacker_kem,
            signer=None,
            update_key_id=True,
        ),
        expected_protected_reason="signature_invalid",
        attacker_kem=attacker_kem,
        complete_attacker=True,
        notes=[
            "The attacker decapsulates the client ciphertext and derives "
            "matching session keys. Only equality booleans are recorded.",
        ],
    )


# ---------------------------------------------------------------------------
# N2 — embedded / network-supplied ML-DSA verification key trusted
# ---------------------------------------------------------------------------


def _attacker_signed_package(envelope: bytes) -> tuple[bytes, Any]:
    attacker_kem, attacker_sig = attacks.attacker_material()
    tampered = attacks.replace_kem_key(
        envelope,
        attacker_kem,
        signer=attacker_sig,
        update_key_id=True,
        update_signing_key_id=True,
        attacker_signer=attacker_sig,
    )
    return tampered, attacker_sig


def n2_t4_attacker_signature() -> dict[str, Any]:
    attacker_kem, attacker_sig = attacks.attacker_material()
    control = _weaknesses(NaiveWeakness.TRUST_PINNING)
    return _run_source_comparison(
        test_id="T4",
        attack="attacker ML-DSA-65 signature over substituted package",
        protection_tested="independently pinned signing key",
        config_id="N2_trust_pinning_network_key",
        control=control,
        network_signing_key=attacker_sig.public_key,
        transform=lambda envelope: _attacker_signed_package(envelope)[0],
        expected_protected_reason="signature_invalid",
        attacker_kem=attacker_kem,
        complete_attacker=True,
        notes=[
            "The naive client trusts the verification key supplied over the "
            "same untrusted channel; the protected client uses its pin.",
        ],
    )


def n2_t5_network_supplied_key() -> dict[str, Any]:
    attacker_kem, attacker_sig = attacks.attacker_material()
    control = _weaknesses(NaiveWeakness.TRUST_PINNING)
    return _run_source_comparison(
        test_id="T5",
        attack="network-supplied ML-DSA verification-key substitution",
        protection_tested="independent trust anchor",
        config_id="N2_trust_pinning_network_key",
        control=control,
        network_signing_key=attacker_sig.public_key,
        transform=lambda envelope: _attacker_signed_package(envelope)[0],
        expected_protected_reason="signature_invalid",
        attacker_kem=attacker_kem,
        complete_attacker=True,
        notes=[
            "The attack payload is the same attacker-signed package as T4; "
            "the network key is the attacker's own verification key.",
        ],
    )


# ---------------------------------------------------------------------------
# N3 — missing server identity binding
# ---------------------------------------------------------------------------


def n3_t6_server_identity() -> dict[str, Any]:
    control = _weaknesses(NaiveWeakness.IDENTITY_BINDING)
    return _run_source_comparison(
        test_id="T6",
        attack="server-B-signed package claiming server-A identity",
        protection_tested="server identity binding",
        config_id="N3_identity_binding",
        control=control,
        server_id=SERVER_B_ID,
        transform=lambda envelope: attacks.resign(
            envelope,
            server_b_signing_keypair(),
            server_id=SERVER_A_ID,
        ),
        expected_protected_reason="identity_mismatch",
        complete_attacker=False,
        notes=[
            "The package remains validly signed by the pinned server-B key; "
            "only the claimed server identity differs.",
            "The failure is that the naive client accepts the wrong identity; "
            "no attacker KEM key is involved, so decapsulation is not claimed.",
        ],
    )


# ---------------------------------------------------------------------------
# N4 — missing algorithm and version policy
# ---------------------------------------------------------------------------


def n4_t7_suite_512() -> dict[str, Any]:
    control = _weaknesses(NaiveWeakness.SUITE_POLICY)
    return _run_source_comparison(
        test_id="T7a",
        attack="validly signed ML-KEM-512 identifier",
        protection_tested="fixed suite policy",
        config_id="N4_suite_policy",
        control=control,
        transform=lambda envelope: attacks.resign(
            envelope,
            server_a_signing_keypair(),
            kem_algorithm="ML-KEM-512",
        ),
        expected_protected_reason="suite_not_allowed",
        complete_attacker=False,
        notes=[
            "No ML-KEM-512 cryptographic operation is performed. The key "
            "bytes remain a 1184-byte ML-KEM-768 key; the naive client accepts "
            "the identifier and encapsulates with ML-KEM-768.",
        ],
    )


def n4_t7_suite_1024() -> dict[str, Any]:
    control = _weaknesses(NaiveWeakness.SUITE_POLICY)
    return _run_source_comparison(
        test_id="T7b",
        attack="validly signed ML-KEM-1024 identifier",
        protection_tested="fixed suite policy",
        config_id="N4_suite_policy",
        control=control,
        transform=lambda envelope: attacks.resign(
            envelope,
            server_a_signing_keypair(),
            kem_algorithm="ML-KEM-1024",
        ),
        expected_protected_reason="suite_not_allowed",
        complete_attacker=False,
        notes=[
            "No ML-KEM-1024 operation is performed. The key bytes remain a "
            "1184-byte ML-KEM-768 key; the naive client accepts the identifier "
            "and encapsulates with ML-KEM-768.",
        ],
    )


def n4_t7_version_downgrade() -> dict[str, Any]:
    control = _weaknesses(NaiveWeakness.VERSION_POLICY)
    return _run_source_comparison(
        test_id="T7c",
        attack="protocol-version downgrade to version 0",
        protection_tested="fixed protocol-version policy",
        config_id="N4_version_policy",
        control=control,
        transform=lambda envelope: attacks.resign(
            envelope,
            server_a_signing_keypair(),
            protocol_version=0,
        ),
        expected_protected_reason="protocol_version_mismatch",
        complete_attacker=False,
        notes=[
            "The naive client skips both the policy version check and the "
            "ClientHello version comparison, so the downgraded package is "
            "accepted and encapsulated. Completion is not needed to "
            "demonstrate the policy failure.",
        ],
    )


# ---------------------------------------------------------------------------
# N5 — incomplete signed metadata binding
# ---------------------------------------------------------------------------


def _metadata_case(
    *,
    test_id: str,
    field: str,
    changes: dict[str, object],
    control: NaiveControlConfig,
    config_id: str,
    expected_protected_reason: str,
    attacker_kem: Any = None,
    complete_attacker: bool = True,
) -> dict[str, Any]:
    return _run_source_comparison(
        test_id=test_id,
        attack=f"tampered signed metadata field: {field}",
        protection_tested=f"binding/validation of {field}",
        config_id=config_id,
        control=control,
        transform=lambda envelope: attacks.resign(
            envelope, server_a_signing_keypair(), **changes
        ),
        expected_protected_reason=expected_protected_reason,
        attacker_kem=attacker_kem,
        complete_attacker=complete_attacker,
        notes=[
            "The package is re-signed by the trusted test-only server key, so "
            "the signature is valid and the named metadata check is isolated.",
        ],
    )


def n5_t8_key_id() -> dict[str, Any]:
    return _metadata_case(
        test_id="T8a",
        field="key_id",
        changes={"key_id": bytes(32)},
        control=_weaknesses(NaiveWeakness.KEM_KEY_ID),
        config_id="N5_kem_key_id",
        expected_protected_reason="key_id_mismatch",
        complete_attacker=False,
    )


def n5_t8_algorithm() -> dict[str, Any]:
    return _metadata_case(
        test_id="T8b",
        field="kem_algorithm",
        changes={"kem_algorithm": "ML-KEM-512"},
        control=_weaknesses(NaiveWeakness.SUITE_POLICY),
        config_id="N5_suite_policy",
        expected_protected_reason="suite_not_allowed",
        complete_attacker=False,
    )


def n5_t8_identity() -> dict[str, Any]:
    return _metadata_case(
        test_id="T8c",
        field="server_id",
        changes={"server_id": SERVER_B_ID},
        control=_weaknesses(NaiveWeakness.IDENTITY_BINDING),
        config_id="N5_identity_binding",
        expected_protected_reason="identity_mismatch",
        complete_attacker=False,
    )


def n5_t8_version() -> dict[str, Any]:
    return _metadata_case(
        test_id="T8d",
        field="protocol_version",
        changes={"protocol_version": 0},
        control=_weaknesses(NaiveWeakness.VERSION_POLICY),
        config_id="N5_version_policy",
        expected_protected_reason="protocol_version_mismatch",
        complete_attacker=False,
    )


def n5_t8_expiry() -> dict[str, Any]:
    return _metadata_case(
        test_id="T8e",
        field="not_after",
        changes={
            "not_before": FROZEN_NOW - 60,
            "not_after": FROZEN_NOW - 1,
        },
        control=_weaknesses(NaiveWeakness.FRESHNESS),
        config_id="N5_freshness",
        expected_protected_reason="expired",
        complete_attacker=False,
    )


def n5_t8_epoch() -> dict[str, Any]:
    return _metadata_case(
        test_id="T8f",
        field="epoch",
        changes={"epoch": 1},
        control=_weaknesses(NaiveWeakness.EPOCH_POLICY),
        config_id="N5_epoch_policy",
        expected_protected_reason="epoch_not_allowed",
        complete_attacker=False,
    )


def n5_t8_resource() -> dict[str, Any]:
    return _metadata_case(
        test_id="T8g",
        field="resource",
        changes={"resource": "resource:other"},
        control=_weaknesses(NaiveWeakness.RESOURCE_BINDING),
        config_id="N5_resource_binding",
        expected_protected_reason="resource_mismatch",
        complete_attacker=False,
    )

# ---------------------------------------------------------------------------
# N6 — missing session and freshness binding
# ---------------------------------------------------------------------------


def n6_t9_replay_new_challenge() -> dict[str, Any]:
    control = _weaknesses(NaiveWeakness.SESSION_BINDING)
    return _run_source_comparison(
        test_id="T9a",
        attack="old signed package delivered to a new client session",
        protection_tested="session-id, nonce and resource binding",
        config_id="N6_session_binding",
        control=control,
        client_session_id=attacks.OTHER_SESSION_ID,
        client_nonce=attacks.OTHER_CLIENT_NONCE,
        transform=lambda envelope: envelope,
        expected_protected_reason="session_mismatch",
        complete_attacker=False,
        notes=[
            "The source package is valid and correctly signed for the source "
            "challenge; only the receiving client challenge differs.",
            "The naive client accepts the stale package and encapsulates. No "
            "attacker KEM key is involved, so decapsulation is not claimed.",
        ],
    )


def n6_t9_expired_package() -> dict[str, Any]:
    control = _weaknesses(NaiveWeakness.FRESHNESS)
    return _run_source_comparison(
        test_id="T9b",
        attack="signed package delivered after its not_after time",
        protection_tested="package freshness window",
        config_id="N6_freshness",
        control=control,
        transform=lambda envelope: envelope,
        expected_protected_reason="expired",
        complete_attacker=False,
        source_now=FROZEN_NOW,
        now=FROZEN_NOW + 61,
        notes=[
            "Only the injectable clock is advanced; no wall-clock sleep is "
            "used. The naive client skips the validity window and accepts.",
        ],
    )


def _server_outcome(attempt: dict[str, Any]) -> dict[str, Any]:
    return {
        "accepted": attempt["accepted"],
        "reason": attempt["reason"],
        "server_pending": attempt["server_pending"],
    }


def _run_server_side_case(
    *,
    server_factory: Any,
    advance_seconds: int,
) -> dict[str, Any]:
    clock = FrozenClock(FROZEN_NOW)
    server = server_factory(clock)
    client = attacks.make_client(
        clock,
        _trust(),
        session_id=attacks.SESSION_ID,
        nonce=attacks.CLIENT_NONCE,
    )
    hello = client.create_client_hello(
        expected_server_id=server.server_id, resource=DEFAULT_RESOURCE
    )
    envelope = server.receive_client_hello(hello)
    client_attempt = attempt_package(client, envelope)
    if not client_attempt["accepted"]:
        return {
            "setup_error": "client rejected the legitimate package",
            "client_reason": client_attempt["reason"],
        }

    ciphertext = client_attempt["client_message"]
    if advance_seconds:
        clock.advance(advance_seconds)

    first = attempt_server(server, ciphertext)
    second = attempt_server(server, ciphertext)
    pending_before_cleanup = server.pending_sessions
    aborted = server.abort(attacks.session_id_of(hello))
    client.abort()
    return {
        "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
        "first": _server_outcome(first),
        "second": _server_outcome(second),
        "pending_before_cleanup": pending_before_cleanup,
        "cleanup": {
            "server_sessions_aborted": int(aborted),
            "server_pending_after": server.pending_sessions,
            "client_pending_after": client.has_pending_session,
        },
    }


def compare_server_replay(
    *,
    test_id: str,
    attack: str,
    protection_tested: str,
    config_id: str,
    control: NaiveControlConfig,
    advance_seconds: int,
    expected_protected_reason: str,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    protected = _run_server_side_case(
        server_factory=lambda clock: attacks.make_server(clock),
        advance_seconds=advance_seconds,
    )
    naive = _run_server_side_case(
        server_factory=lambda clock: _naive_server(clock, control),
        advance_seconds=advance_seconds,
    )

    if advance_seconds:
        protected_ok = (
            not protected["first"]["accepted"]
            and protected["first"]["reason"] == expected_protected_reason
        )
        naive_ok = naive["first"]["accepted"]
        attack_success = naive["first"]["accepted"]
        case = "expired pending session"
    else:
        protected_ok = (
            protected["first"]["accepted"]
            and not protected["second"]["accepted"]
            and protected["second"]["reason"] == expected_protected_reason
        )
        naive_ok = naive["first"]["accepted"] and naive["second"]["accepted"]
        attack_success = naive["second"]["accepted"]
        case = "exact client ciphertext replay"

    return {
        "test_id": test_id,
        "attack": attack,
        "protection_tested": protection_tested,
        "config_id": config_id,
        "disabled_protections": sorted(
            item.value for item in control.disabled
        ),
        "same_payload_for_both": False,
        "same_attack_transformation": True,
        "case": case,
        "naive": {
            "ciphertext_sha256": naive.get("ciphertext_sha256"),
            "first": naive.get("first"),
            "second": naive.get("second"),
            "attack_success": attack_success,
            "attacker_session_established": False,
            "cleanup": naive.get("cleanup"),
            "status": "PASS" if naive_ok else "FAIL",
        },
        "protected": {
            "ciphertext_sha256": protected.get("ciphertext_sha256"),
            "first": protected.get("first"),
            "second": protected.get("second"),
            "attack_success": False,
            "attacker_session_established": False,
            "cleanup": protected.get("cleanup"),
            "status": "PASS" if protected_ok else "FAIL",
        },
        "notes": (notes or [])
        + [
            "Each side receives the ciphertext produced against its own "
            "server instance and applies the identical replay or post-expiry "
            "transformation. ML-DSA signatures are randomized, so the two "
            "independent servers do not produce byte-identical envelopes; "
            "the payload hashes are recorded separately.",
            "The attacker does not obtain session keys; the observed failure "
            "is server acceptance of replayed or stale state.",
        ],
        "status": "PASS" if protected_ok and naive_ok else "FAIL",
    }


def n6_t9_server_replay() -> dict[str, Any]:
    return compare_server_replay(
        test_id="T9c",
        attack="replay an exact client ciphertext after a successful handshake",
        protection_tested="server-side single-use consumed state",
        config_id="N6_consumed_state",
        control=_weaknesses(NaiveWeakness.CONSUMED_STATE),
        advance_seconds=0,
        expected_protected_reason="session_consumed",
        notes=[
            "The protected server consumes the pending session before "
            "structure and confirmation checks; the naive server deliberately "
            "restores it after a successful decapsulation.",
        ],
    )


def n6_t9_server_expiry() -> dict[str, Any]:
    return compare_server_replay(
        test_id="T9d",
        attack="client ciphertext delivered after the server pending session expiry",
        protection_tested="server-side pending-session freshness",
        config_id="N6_server_freshness",
        control=_weaknesses(NaiveWeakness.SERVER_FRESHNESS),
        advance_seconds=61,
        expected_protected_reason="session_expired",
        notes=[
            "The protected server rejects the ciphertext after the package "
            "validity window. The naive server's clock is clamped to the "
            "pending session's not_after boundary, so its comparison passes.",
        ],
    )


def compare_client_second_package(
    *,
    test_id: str,
    attack: str,
    protection_tested: str,
    config_id: str,
    control: NaiveControlConfig,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    clock = FrozenClock(FROZEN_NOW)
    trust = _trust()

    protected_client = attacks.make_client(clock, trust)
    protected_server = attacks.make_server(clock)
    protected_hello, protected_envelope = attacks.start(
        protected_client, protected_server
    )
    protected_first = attempt_package(
        protected_client, protected_envelope
    )
    protected_second = attempt_package(
        protected_client, protected_envelope
    )
    protected_pending_before_cleanup = protected_client.has_pending_session
    protected_client.abort()
    protected_server.abort(attacks.session_id_of(protected_hello))

    naive_client = _naive_client(clock, trust, control)
    naive_server = attacks.make_server(clock)
    naive_hello, naive_envelope = attacks.start(
        naive_client, naive_server
    )
    naive_first = attempt_package(naive_client, naive_envelope)
    naive_second = attempt_package(naive_client, naive_envelope)
    naive_pending_before_cleanup = naive_client.has_pending_session
    naive_client.abort()
    naive_server.abort(attacks.session_id_of(naive_hello))

    protected_ok = (
        protected_first["accepted"]
        and not protected_second["accepted"]
        and protected_second["reason"] == "no_pending_session"
        and protected_second["encapsulation_delta"] == 0
    )
    naive_ok = (
        naive_first["accepted"]
        and naive_second["accepted"]
        and naive_second["encapsulation_delta"] == 1
    )
    return {
        "test_id": test_id,
        "attack": attack,
        "protection_tested": protection_tested,
        "config_id": config_id,
        "disabled_protections": sorted(
            item.value for item in control.disabled
        ),
        "same_payload_for_both": True,
        "naive": {
            "first": {
                "accepted": naive_first["accepted"],
                "reason": naive_first["reason"],
                "encapsulation_delta": naive_first["encapsulation_delta"],
            },
            "second": {
                "accepted": naive_second["accepted"],
                "reason": naive_second["reason"],
                "encapsulation_delta": naive_second["encapsulation_delta"],
            },
            "attack_success": naive_second["accepted"],
            "attacker_session_established": False,
            "cleanup": {
                "client_pending_before_cleanup": (
                    naive_pending_before_cleanup
                ),
                "client_pending_after": naive_client.has_pending_session,
                "server_pending_after": naive_server.pending_sessions,
            },
            "status": "PASS" if naive_ok else "FAIL",
        },
        "protected": {
            "first": {
                "accepted": protected_first["accepted"],
                "reason": protected_first["reason"],
                "encapsulation_delta": protected_first["encapsulation_delta"],
            },
            "second": {
                "accepted": protected_second["accepted"],
                "reason": protected_second["reason"],
                "encapsulation_delta": protected_second[
                    "encapsulation_delta"
                ],
            },
            "attack_success": False,
            "attacker_session_established": False,
            "cleanup": {
                "client_pending_before_cleanup": (
                    protected_pending_before_cleanup
                ),
                "client_pending_after": protected_client.has_pending_session,
                "server_pending_after": protected_server.pending_sessions,
            },
            "status": "PASS" if protected_ok else "FAIL",
        },
        "notes": (notes or [])
        + [
            "The naive client deliberately forgets that it already processed "
            "a package and re-encapsulates; the protected client rejects the "
            "second package before any encapsulation.",
        ],
        "status": "PASS" if protected_ok and naive_ok else "FAIL",
    }


def n6_t9_second_package() -> dict[str, Any]:
    return compare_client_second_package(
        test_id="T9e",
        attack="second key package in the same client session",
        protection_tested="client-side consumed state",
        config_id="N6_client_consumed_state",
        control=_weaknesses(NaiveWeakness.CLIENT_CONSUMED_STATE),
    )


# ---------------------------------------------------------------------------
# N7 — missing resource / audience binding
# ---------------------------------------------------------------------------


def n7_t10_cross_resource() -> dict[str, Any]:
    control = _weaknesses(NaiveWeakness.RESOURCE_BINDING)
    return _run_source_comparison(
        test_id="T10a",
        attack="package for resource A delivered to a client requesting resource B",
        protection_tested="resource / audience binding",
        config_id="N7_resource_binding",
        control=control,
        resource="resource:other",
        source_resource=DEFAULT_RESOURCE,
        transform=lambda envelope: envelope,
        expected_protected_reason="resource_mismatch",
        complete_attacker=False,
        notes=[
            "Session id and nonce still match, so the protected rejection is "
            "specifically the resource comparison.",
            "The naive client keeps session and nonce checks but drops only "
            "the resource/audience comparison.",
        ],
    )


def n7_t10_cross_session() -> dict[str, Any]:
    control = _weaknesses(NaiveWeakness.SESSION_BINDING)
    return _run_source_comparison(
        test_id="T10b",
        attack="package from session A reused in a different client session A'",
        protection_tested="session / challenge binding",
        config_id="N7_session_binding",
        control=control,
        client_session_id=attacks.OTHER_SESSION_ID,
        client_nonce=attacks.OTHER_CLIENT_NONCE,
        transform=lambda envelope: envelope,
        expected_protected_reason="session_mismatch",
        complete_attacker=False,
        notes=[
            "This is the T10 cross-session matrix cell; it uses the same "
            "transformation as T9a and is retained separately so the "
            "comparison table reports each required row.",
        ],
    )


# ---------------------------------------------------------------------------
# N8 — fully weakened aggregate configuration
# ---------------------------------------------------------------------------


def n8_fully_weakened() -> dict[str, Any]:
    attacker_kem, attacker_sig = attacks.attacker_material()
    control = NaiveControlConfig.naive()
    return _run_source_comparison(
        test_id="N8",
        attack="attacker-signed substituted package against the fully weakened configuration",
        protection_tested="all named protections (aggregate risk)",
        config_id="N8_fully_weakened",
        control=control,
        network_signing_key=attacker_sig.public_key,
        transform=lambda envelope: _attacker_signed_package(envelope)[0],
        expected_protected_reason="signature_invalid",
        attacker_kem=attacker_kem,
        complete_attacker=True,
        notes=[
            "This is the only scenario that disables every named protection. "
            "It demonstrates aggregate risk and is not a deployment model.",
            "The attacker decapsulates the naive client ciphertext and "
            "derives matching session keys; only equality booleans are kept.",
        ],
    )


SCENARIOS = (
    n1_t2_kem_key_flip,
    n1_t3_attacker_kem_key,
    n2_t4_attacker_signature,
    n2_t5_network_supplied_key,
    n3_t6_server_identity,
    n4_t7_suite_512,
    n4_t7_suite_1024,
    n4_t7_version_downgrade,
    n5_t8_key_id,
    n5_t8_algorithm,
    n5_t8_identity,
    n5_t8_version,
    n5_t8_expiry,
    n5_t8_epoch,
    n5_t8_resource,
    n6_t9_replay_new_challenge,
    n6_t9_expired_package,
    n6_t9_server_replay,
    n6_t9_server_expiry,
    n6_t9_second_package,
    n7_t10_cross_resource,
    n7_t10_cross_session,
    n8_fully_weakened,
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _source_hashes() -> dict[str, str]:
    repo_root = EXPERIMENT_DIR.parents[1]
    paths = {
        "src/qpriv_zta/crypto.py": repo_root / "src/qpriv_zta/crypto.py",
        "src/qpriv_zta/handshake.py": repo_root
        / "src/qpriv_zta/handshake.py",
        "src/qpriv_zta/keypackage.py": repo_root
        / "src/qpriv_zta/keypackage.py",
        "src/qpriv_zta/policy.py": repo_root / "src/qpriv_zta/policy.py",
        "src/qpriv_zta/trust.py": repo_root / "src/qpriv_zta/trust.py",
        "experiments/E11_key_substitution/attacks.py": EXPERIMENT_DIR
        / "attacks.py",
        "experiments/E11_key_substitution/naive_control.py": EXPERIMENT_DIR
        / "naive_control.py",
        "experiments/E11_key_substitution/p4_harness.py": EXPERIMENT_DIR
        / "p4_harness.py",
    }
    return {
        name: _sha256_file(path)
        for name, path in sorted(paths.items())
    }


def run_all() -> dict[str, Any]:
    tests = [scenario() for scenario in SCENARIOS]
    passed = sum(1 for item in tests if item["status"] == "PASS")
    failed = len(tests) - passed
    return {
        "phase": "P4",
        "harness": (
            "in-process byte-level message transformer; not sockets/TLS; "
            "same P3 payload transformations where applicable"
        ),
        "clock": f"FrozenClock({FROZEN_NOW})",
        "configurations": {
            "N1a_signature_only": ["signature"],
            "N1b_signature_and_kem_key_id": ["signature", "kem_key_id"],
            "N2_trust_pinning_network_key": ["trust_pinning"],
            "N3_identity_binding": ["identity_binding"],
            "N4_suite_policy": ["suite_policy"],
            "N4_version_policy": ["version_policy"],
            "N5_kem_key_id": ["kem_key_id"],
            "N5_suite_policy": ["suite_policy"],
            "N5_identity_binding": ["identity_binding"],
            "N5_version_policy": ["version_policy"],
            "N5_freshness": ["freshness"],
            "N5_epoch_policy": ["epoch_policy"],
            "N5_resource_binding": ["resource_binding"],
            "N6_session_binding": ["session_binding"],
            "N6_freshness": ["freshness"],
            "N6_consumed_state": ["consumed_state"],
            "N6_server_freshness": ["server_freshness"],
            "N6_client_consumed_state": ["client_consumed_state"],
            "N7_resource_binding": ["resource_binding"],
            "N7_session_binding": ["session_binding"],
            "N8_fully_weakened": sorted(
                item.value for item in NaiveControlConfig.naive().disabled
            ),
        },
        "source_sha256": _source_hashes(),
        "summary": {
            "all_passed": failed == 0,
            "passed": passed,
            "failed": failed,
            "total": len(tests),
        },
        "notes": [
            "The protected reference is the unchanged src/qpriv_zta client and server.",
            "Naive PASS means the deliberate weakness was successfully exploited; it is not a security success.",
            "No private keys, seeds, shared secrets, session keys or confirmation tags are recorded.",
            "Attacker decapsulation is recorded only as booleans after an in-memory constant-time comparison.",
            "P4 does not run P5 trial counts, E12 or E13.",
        ],
        "tests": tests,
    }
