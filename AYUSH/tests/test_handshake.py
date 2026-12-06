"""P2 tests: protected handshake, freshness, policy and cleanup.

Attack-harness tests (T2-T10) are intentionally not included here; this file
only verifies the protected reference protocol and the required fail-closed
properties.
"""

from dataclasses import replace

import pytest

from e11_fixtures import (
    DEFAULT_RESOURCE,
    FROZEN_NOW,
    SERVER_A_ID,
    SERVER_B_ID,
    server_a_signing_keypair,
    server_b_signing_keypair,
    trust_store_mapping,
)
from qpriv_zta import canonical
from qpriv_zta.clock import FrozenClock
from qpriv_zta.crypto import (
    KEM_CIPHERTEXT_BYTES,
    KEM_PUBLIC_KEY_BYTES,
    constant_time_equal,
    generate_kem_keypair,
    signature_key_id,
)
from qpriv_zta.errors import ProtocolRejection, Reason
from qpriv_zta.handshake import (
    CLIENT_CIPHERTEXT_DOMAIN,
    Client,
    ClientHello,
    ClientKemCiphertext,
    Server,
    ServerFinished,
    SessionKeys,
    compute_transcript_hash,
    derive_session_keys,
)
from qpriv_zta.keypackage import KeyPackage, SignedKeyPackage, sign_key_package
from qpriv_zta.policy import ProtocolPolicy
from qpriv_zta.trust import TrustStore


@pytest.fixture
def clock() -> FrozenClock:
    return FrozenClock(FROZEN_NOW)


@pytest.fixture
def trust() -> TrustStore:
    return TrustStore(trust_store_mapping())


@pytest.fixture
def client(trust, clock) -> Client:
    return Client(trust_store=trust, clock=clock, policy=ProtocolPolicy())


@pytest.fixture
def server(clock) -> Server:
    return Server(
        server_id=SERVER_A_ID,
        signing_keypair=server_a_signing_keypair(),
        clock=clock,
    )


@pytest.fixture
def server_b(clock) -> Server:
    return Server(
        server_id=SERVER_B_ID,
        signing_keypair=server_b_signing_keypair(),
        clock=clock,
    )


def start(client: Client, server: Server, resource: str = DEFAULT_RESOURCE):
    hello = client.create_client_hello(
        expected_server_id=server.server_id, resource=resource
    )
    envelope = server.receive_client_hello(hello)
    package = SignedKeyPackage.decode(envelope).package()
    return hello, envelope, package


def resign(
    envelope: bytes, signing_keypair, **changes
) -> bytes:
    fields = SignedKeyPackage.decode(envelope).package().to_fields()
    fields.update(changes)
    package = KeyPackage.from_fields(fields)
    return sign_key_package(signing_keypair, package).encode()


def assert_rejected(
    client: Client, envelope: bytes, reason: Reason
) -> ProtocolRejection:
    calls_before = client.encapsulation_calls
    with pytest.raises(ProtocolRejection) as exc_info:
        client.receive_server_key_package(envelope)
    assert exc_info.value.reason == str(reason)
    assert client.encapsulation_calls == calls_before
    assert client.encapsulation_calls == 0
    assert not client.has_pending_session
    return exc_info.value


def complete(client: Client, server: Server):
    _, envelope, _ = start(client, server)
    client_message = client.receive_server_key_package(envelope)
    result = server.receive_client_ciphertext(client_message)
    keys = client.receive_server_finished(result.server_finished_message)
    return keys, result


# ---------------------------------------------------------------------------
# Legitimate handshake and key agreement
# ---------------------------------------------------------------------------


def test_legitimate_handshake_roundtrip(client, server):
    keys, result = complete(client, server)

    assert isinstance(keys, SessionKeys)
    assert result.client_finished_verified is True
    assert client.encapsulation_calls == 1
    assert not client.has_pending_session
    assert server.pending_sessions == 0

    assert keys.transcript_hash == result.keys.transcript_hash
    assert constant_time_equal(
        keys.client_to_server, result.keys.client_to_server
    )
    assert constant_time_equal(
        keys.server_to_client, result.keys.server_to_client
    )
    assert constant_time_equal(
        keys.client_confirmation, result.keys.client_confirmation
    )
    assert constant_time_equal(
        keys.server_confirmation, result.keys.server_confirmation
    )


def test_session_keys_are_domain_separated(client, server):
    keys, _ = complete(client, server)
    derived = {
        keys.client_to_server,
        keys.server_to_client,
        keys.client_confirmation,
        keys.server_confirmation,
    }
    assert len(derived) == 4
    assert all(len(key) == 32 for key in derived)


def test_ephemeral_kem_key_is_unique_per_session(client, server, clock, trust):
    _, envelope_one, package_one = start(client, server)
    other_client = Client(
        trust_store=trust, clock=clock, policy=ProtocolPolicy()
    )
    _, _, package_two = start(other_client, server)

    assert package_one.kem_public_key != package_two.kem_public_key
    assert package_one.key_id != package_two.key_id
    assert server.pending_sessions == 2

    # The first client's package is bound to its own session.
    other_client.abort()
    client.abort()


def test_transcript_hash_changes_with_each_transcript_input():
    base = compute_transcript_hash(b"hello", b"exchange", b"ciphertext")
    assert base != compute_transcript_hash(
        b"other", b"exchange", b"ciphertext"
    )
    assert base != compute_transcript_hash(
        b"hello", b"other", b"ciphertext"
    )
    assert base != compute_transcript_hash(
        b"hello", b"exchange", b"ciphertext2"
    )


def test_derive_session_keys_has_distinct_labels():
    keys = derive_session_keys(b"\x01" * 32, b"\x02" * 32)
    assert len(
        {
            keys.client_to_server,
            keys.server_to_client,
            keys.client_confirmation,
            keys.server_confirmation,
        }
    ) == 4


# ---------------------------------------------------------------------------
# Signature, trust and identity
# ---------------------------------------------------------------------------


def test_package_for_other_server_fails_under_expected_pin(
    client, server, server_b, clock, trust
):
    # The client has an outstanding hello for server-a, then receives a
    # package legitimately signed by server-b.
    start(client, server)
    other_client = Client(
        trust_store=trust, clock=clock, policy=ProtocolPolicy()
    )
    _, envelope_b, _ = start(other_client, server_b)
    assert_rejected(client, envelope_b, Reason.SIGNATURE_INVALID)


def test_identity_mismatch_with_valid_pinned_signature(
    client, server
):
    _, envelope, _ = start(client, server)
    mismatched = resign(
        envelope,
        server_a_signing_keypair(),
        server_id=SERVER_B_ID,
    )
    assert_rejected(client, mismatched, Reason.IDENTITY_MISMATCH)


def test_unknown_server_identity_is_rejected(trust, clock, server):
    other_client = Client(
        trust_store=trust, clock=clock, policy=ProtocolPolicy()
    )
    _, envelope, _ = start(other_client, server)

    victim = Client(
        trust_store=trust, clock=clock, policy=ProtocolPolicy()
    )
    victim.create_client_hello(
        expected_server_id="server-unknown", resource=DEFAULT_RESOURCE
    )
    assert_rejected(victim, envelope, Reason.UNKNOWN_SERVER)


def test_signing_key_id_mismatch_rejected(client, server):
    _, envelope, _ = start(client, server)
    mismatched = resign(
        envelope,
        server_a_signing_keypair(),
        signing_key_id=signature_key_id(
            server_b_signing_keypair().public_key
        ),
    )
    assert_rejected(
        client, mismatched, Reason.SIGNING_KEY_ID_MISMATCH
    )


def test_invalid_signature_rejected(client, server):
    _, envelope, _ = start(client, server)
    signed = SignedKeyPackage.decode(envelope)
    tampered = bytearray(signed.signature)
    tampered[0] ^= 0x01
    bad = SignedKeyPackage(
        package_bytes=signed.package_bytes,
        signature=bytes(tampered),
    ).encode()
    assert_rejected(client, bad, Reason.SIGNATURE_INVALID)


def test_modified_kem_key_with_original_signature_rejected(
    client, server
):
    _, envelope, _ = start(client, server)
    signed = SignedKeyPackage.decode(envelope)
    package = signed.package()
    replacement = generate_kem_keypair(bytes(reversed(range(64))))
    mutated_package = KeyPackage.from_fields(
        {
            **package.to_fields(),
            "kem_public_key": replacement.public_key,
        }
    )
    bad = SignedKeyPackage(
        package_bytes=mutated_package.encode(),
        signature=signed.signature,
    ).encode()
    assert_rejected(client, bad, Reason.SIGNATURE_INVALID)


def test_key_id_mismatch_rejected(client, server):
    _, envelope, _ = start(client, server)
    mismatched = resign(
        envelope, server_a_signing_keypair(), key_id=b"\x99" * 32
    )
    assert_rejected(client, mismatched, Reason.KEY_ID_MISMATCH)


def test_kem_public_key_length_rejected(client, server):
    _, envelope, package = start(client, server)
    truncated = resign(
        envelope,
        server_a_signing_keypair(),
        kem_public_key=package.kem_public_key[:-1],
    )
    assert_rejected(client, truncated, Reason.KEM_KEY_LENGTH)


def test_malformed_package_encoding_rejected(client, server):
    start(client, server)
    assert_rejected(client, b"not-a-key-package", Reason.MALFORMED_ENCODING)


# ---------------------------------------------------------------------------
# Session, nonce and resource binding
# ---------------------------------------------------------------------------


def test_wrong_session_id_rejected(client, server):
    _, envelope, _ = start(client, server)
    mismatched = resign(
        envelope,
        server_a_signing_keypair(),
        session_id=b"\x42" * 32,
    )
    assert_rejected(client, mismatched, Reason.SESSION_MISMATCH)


def test_wrong_client_nonce_rejected(client, server):
    _, envelope, _ = start(client, server)
    mismatched = resign(
        envelope,
        server_a_signing_keypair(),
        client_nonce=b"\x43" * 32,
    )
    assert_rejected(client, mismatched, Reason.NONCE_MISMATCH)


def test_wrong_resource_rejected(client, server):
    _, envelope, _ = start(client, server)
    mismatched = resign(
        envelope,
        server_a_signing_keypair(),
        resource="resource:other",
    )
    assert_rejected(client, mismatched, Reason.RESOURCE_MISMATCH)


# ---------------------------------------------------------------------------
# Version, suite and epoch policy
# ---------------------------------------------------------------------------


def test_wrong_protocol_version_rejected(client, server):
    _, envelope, _ = start(client, server)
    mismatched = resign(
        envelope, server_a_signing_keypair(), protocol_version=2
    )
    assert_rejected(
        client, mismatched, Reason.PROTOCOL_VERSION_MISMATCH
    )


@pytest.mark.parametrize("suite", ["ML-KEM-512", "ML-KEM-1024"])
def test_unapproved_kem_identifier_rejected_even_if_signed(
    client, server, suite
):
    # ML-KEM-512 is only ever an unsupported identifier here. ML-KEM-1024 is
    # supported by the library but forbidden by the fixed E11 policy. No
    # cryptographic operation for either alternative is exercised.
    _, envelope, _ = start(client, server)
    mismatched = resign(
        envelope, server_a_signing_keypair(), kem_algorithm=suite
    )
    assert_rejected(client, mismatched, Reason.SUITE_NOT_ALLOWED)


def test_unapproved_signature_suite_rejected(client, server):
    _, envelope, _ = start(client, server)
    mismatched = resign(
        envelope, server_a_signing_keypair(), sig_algorithm="ML-DSA-44"
    )
    assert_rejected(client, mismatched, Reason.SUITE_NOT_ALLOWED)


def test_epoch_not_allowed_rejected(trust, clock, server):
    policy = ProtocolPolicy(allowed_epochs=frozenset({0}))
    constrained = Client(
        trust_store=trust, clock=clock, policy=policy
    )
    _, envelope, _ = start(constrained, server)
    mismatched = resign(
        envelope, server_a_signing_keypair(), epoch=1
    )
    assert_rejected(constrained, mismatched, Reason.EPOCH_NOT_ALLOWED)


# ---------------------------------------------------------------------------
# Freshness and injectable clock
# ---------------------------------------------------------------------------


def test_expired_package_rejected(client, server, clock):
    _, envelope, _ = start(client, server)
    clock.advance(61)
    assert_rejected(client, envelope, Reason.EXPIRED)


def test_not_yet_valid_package_rejected(client, server):
    _, envelope, _ = start(client, server)
    future = resign(
        envelope,
        server_a_signing_keypair(),
        not_before=FROZEN_NOW + 10,
        not_after=FROZEN_NOW + 70,
    )
    assert_rejected(client, future, Reason.NOT_YET_VALID)


def test_package_lifetime_above_policy_rejected(client, server):
    _, envelope, _ = start(client, server)
    long_lived = resign(
        envelope,
        server_a_signing_keypair(),
        not_before=FROZEN_NOW,
        not_after=FROZEN_NOW + 121,
    )
    assert_rejected(client, long_lived, Reason.LIFETIME_EXCEEDED)


def test_invalid_validity_interval_rejected(client, server):
    _, envelope, _ = start(client, server)
    invalid = resign(
        envelope,
        server_a_signing_keypair(),
        not_before=FROZEN_NOW,
        not_after=FROZEN_NOW,
    )
    assert_rejected(client, invalid, Reason.INVALID_VALIDITY)


# ---------------------------------------------------------------------------
# Encapsulation gating
# ---------------------------------------------------------------------------


def test_second_key_package_does_not_encapsulate_again(client, server):
    _, envelope, _ = start(client, server)
    client.receive_server_key_package(envelope)
    assert client.encapsulation_calls == 1

    with pytest.raises(ProtocolRejection) as exc_info:
        client.receive_server_key_package(envelope)
    assert exc_info.value.reason == str(Reason.NO_PENDING_SESSION)
    assert client.encapsulation_calls == 1


def test_rejected_package_leaves_no_pending_state(client, server):
    _, envelope, _ = start(client, server)
    invalid = resign(
        envelope, server_a_signing_keypair(), session_id=b"\x00" * 32
    )
    assert_rejected(client, invalid, Reason.SESSION_MISMATCH)
    assert not client.has_pending_session
    assert client.encapsulation_calls == 0


# ---------------------------------------------------------------------------
# Key confirmation
# ---------------------------------------------------------------------------


def test_tampered_ciphertext_fails_client_confirmation(client, server):
    _, envelope, _ = start(client, server)
    client_message = client.receive_server_key_package(envelope)
    message = ClientKemCiphertext.decode(client_message)

    tampered_ct = bytearray(message.kem_ciphertext)
    tampered_ct[0] ^= 0x01
    tampered = ClientKemCiphertext(
        session_id=message.session_id,
        kem_ciphertext=bytes(tampered_ct),
        client_finished=message.client_finished,
    ).encode()

    with pytest.raises(ProtocolRejection) as exc_info:
        server.receive_client_ciphertext(tampered)
    assert exc_info.value.reason == str(Reason.CONFIRMATION_FAILED)
    assert server.pending_sessions == 0
    client.abort()

    # Consumed state cannot be retried.
    with pytest.raises(ProtocolRejection) as replay_exc:
        server.receive_client_ciphertext(tampered)
    assert replay_exc.value.reason == str(Reason.SESSION_CONSUMED)


def test_tampered_client_confirmation_tag_rejected(client, server):
    _, envelope, _ = start(client, server)
    client_message = client.receive_server_key_package(envelope)
    message = ClientKemCiphertext.decode(client_message)

    tampered_tag = bytearray(message.client_finished)
    tampered_tag[0] ^= 0x01
    tampered = ClientKemCiphertext(
        session_id=message.session_id,
        kem_ciphertext=message.kem_ciphertext,
        client_finished=bytes(tampered_tag),
    ).encode()

    with pytest.raises(ProtocolRejection) as exc_info:
        server.receive_client_ciphertext(tampered)
    assert exc_info.value.reason == str(Reason.CONFIRMATION_FAILED)


def test_tampered_server_confirmation_rejected_by_client(
    client, server
):
    _, envelope, _ = start(client, server)
    client_message = client.receive_server_key_package(envelope)
    result = server.receive_client_ciphertext(client_message)

    finished = ServerFinished.decode(result.server_finished_message)
    tampered_tag = bytearray(finished.server_finished)
    tampered_tag[0] ^= 0x01
    tampered = ServerFinished(
        session_id=finished.session_id,
        server_finished=bytes(tampered_tag),
    ).encode()

    with pytest.raises(ProtocolRejection) as exc_info:
        client.receive_server_finished(tampered)
    assert exc_info.value.reason == str(Reason.CONFIRMATION_FAILED)
    assert not client.has_pending_session


def test_server_confirmation_for_other_session_rejected(client, server):
    _, envelope, _ = start(client, server)
    client_message = client.receive_server_key_package(envelope)
    result = server.receive_client_ciphertext(client_message)

    finished = ServerFinished.decode(result.server_finished_message)
    foreign = ServerFinished(
        session_id=b"\x77" * 32,
        server_finished=finished.server_finished,
    ).encode()

    with pytest.raises(ProtocolRejection) as exc_info:
        client.receive_server_finished(foreign)
    assert exc_info.value.reason == str(Reason.SESSION_MISMATCH)


# ---------------------------------------------------------------------------
# Session state, cross-session binding and cleanup
# ---------------------------------------------------------------------------


def test_unknown_session_ciphertext_rejected(server):
    message = ClientKemCiphertext(
        session_id=b"\x01" * 32,
        kem_ciphertext=b"\x00" * KEM_CIPHERTEXT_BYTES,
        client_finished=b"\x00" * 32,
    ).encode()
    with pytest.raises(ProtocolRejection) as exc_info:
        server.receive_client_ciphertext(message)
    assert exc_info.value.reason == str(Reason.NO_PENDING_SESSION)


def test_malformed_ciphertext_for_pending_session_consumes_state(
    client, server
):
    _, envelope, _ = start(client, server)
    client_message = client.receive_server_key_package(envelope)
    message = ClientKemCiphertext.decode(client_message)

    # Bypass ClientKemCiphertext.encode() validation to send a frame that
    # names a real session but carries a wrong-length ciphertext.
    malformed = canonical.encode(
        CLIENT_CIPHERTEXT_DOMAIN,
        {
            "session_id": message.session_id,
            "kem_ciphertext": b"\x00" * 10,
            "client_finished": message.client_finished,
        },
    )

    with pytest.raises(ProtocolRejection) as exc_info:
        server.receive_client_ciphertext(malformed)
    assert exc_info.value.reason == str(Reason.CIPHERTEXT_INVALID)
    assert server.pending_sessions == 0
    client.abort()

    with pytest.raises(ProtocolRejection) as replay_exc:
        server.receive_client_ciphertext(malformed)
    assert replay_exc.value.reason == str(Reason.SESSION_CONSUMED)


def test_cross_session_ciphertext_rejected(client, server, clock):
    _, envelope_one, _ = start(client, server)
    client_message_one = client.receive_server_key_package(envelope_one)
    message_one = ClientKemCiphertext.decode(client_message_one)

    second_client = Client(
        trust_store=client._trust, clock=clock, policy=ProtocolPolicy()
    )
    _, envelope_two, _ = start(second_client, server)
    client_message_two = second_client.receive_server_key_package(
        envelope_two
    )
    message_two = ClientKemCiphertext.decode(client_message_two)

    # Move session one's ciphertext and tag onto session two's identifier.
    crossed = ClientKemCiphertext(
        session_id=message_two.session_id,
        kem_ciphertext=message_one.kem_ciphertext,
        client_finished=message_one.client_finished,
    ).encode()

    with pytest.raises(ProtocolRejection) as exc_info:
        server.receive_client_ciphertext(crossed)
    assert exc_info.value.reason == str(Reason.CONFIRMATION_FAILED)
    assert server.pending_sessions == 1  # session one remains untouched
    client.abort()
    second_client.abort()
    server.abort(message_one.session_id)


def test_server_timeout_cleanup(server, client, clock):
    _, envelope, _ = start(client, server)
    client_message = client.receive_server_key_package(envelope)

    clock.advance(61)
    with pytest.raises(ProtocolRejection) as exc_info:
        server.receive_client_ciphertext(client_message)
    assert exc_info.value.reason == str(Reason.SESSION_EXPIRED)
    assert server.pending_sessions == 0
    client.abort()

    with pytest.raises(ProtocolRejection) as replay_exc:
        server.receive_client_ciphertext(client_message)
    assert replay_exc.value.reason == str(Reason.SESSION_CONSUMED)


def test_server_expire_pending_marks_sessions_consumed(
    server, client, clock
):
    hello, envelope, _ = start(client, server)
    assert server.pending_sessions == 1

    clock.advance(61)
    assert server.expire_pending() == 1
    assert server.pending_sessions == 0

    with pytest.raises(ProtocolRejection) as exc_info:
        server.receive_client_hello(hello)
    assert exc_info.value.reason == str(Reason.SESSION_REUSED)


def test_client_timeout_cleanup(client, server, clock):
    _, envelope, _ = start(client, server)
    client.receive_server_key_package(envelope)
    assert client.has_pending_session

    clock.advance(61)
    assert client.expire_pending() is True
    assert not client.has_pending_session

    with pytest.raises(ProtocolRejection) as exc_info:
        client.receive_server_finished(
            ServerFinished(
                session_id=b"\x00" * 32,
                server_finished=b"\x00" * 32,
            ).encode()
        )
    assert exc_info.value.reason == str(Reason.NO_PENDING_SESSION)


def test_duplicate_session_id_rejected_by_server(server, client):
    hello, _, _ = start(client, server)
    with pytest.raises(ProtocolRejection) as exc_info:
        server.receive_client_hello(hello)
    assert exc_info.value.reason == str(Reason.SESSION_REUSED)


def test_client_hello_for_wrong_server_rejected(server):
    hello = ClientHello(
        session_id=b"\x01" * 32,
        client_nonce=b"\x02" * 32,
        expected_server_id=SERVER_B_ID,
        offered_kem="ML-KEM-768",
        offered_sig="ML-DSA-65",
        requested_resource=DEFAULT_RESOURCE,
        protocol_version=1,
    ).encode()
    with pytest.raises(ProtocolRejection) as exc_info:
        server.receive_client_hello(hello)
    assert exc_info.value.reason == str(Reason.IDENTITY_MISMATCH)


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("offered_kem", "ML-KEM-1024", Reason.SUITE_NOT_ALLOWED),
        ("offered_kem", "ML-KEM-512", Reason.SUITE_NOT_ALLOWED),
        ("protocol_version", 2, Reason.PROTOCOL_VERSION_MISMATCH),
    ],
)
def test_server_rejects_unapproved_client_hello(
    server, field, value, reason
):
    hello = ClientHello(
        session_id=b"\x01" * 32,
        client_nonce=b"\x02" * 32,
        expected_server_id=SERVER_A_ID,
        offered_kem="ML-KEM-768",
        offered_sig="ML-DSA-65",
        requested_resource=DEFAULT_RESOURCE,
        protocol_version=1,
    )
    hello = replace(hello, **{field: value})
    with pytest.raises(ProtocolRejection) as exc_info:
        server.receive_client_hello(hello.encode())
    assert exc_info.value.reason == str(reason)


def test_handshake_does_not_alter_trust_store(client, server, trust):
    before_ids = trust.server_ids
    before_key = trust.lookup(SERVER_A_ID).key_id
    complete(client, server)
    assert trust.server_ids == before_ids
    assert trust.lookup(SERVER_A_ID).key_id == before_key
    with pytest.raises(ProtocolRejection):
        trust.lookup("server-unknown")


def test_session_keys_repr_hides_secret_material(client, server):
    keys, result = complete(client, server)
    text = repr(keys)
    for secret in (
        keys.client_to_server,
        keys.server_to_client,
        keys.client_confirmation,
        keys.server_confirmation,
    ):
        assert secret.hex() not in text
    assert "keys=<redacted>" in text

    result_text = repr(result)
    assert result.server_finished_message.hex() not in result_text
    assert "server_finished_message=<" in result_text
