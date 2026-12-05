"""P2 structural tests for the opt-in P3/P4 negative control.

No attack is executed here. These tests only verify that the negative control
is isolated, strict by default, explicitly configurable, and behaviourally
identical to the reference client when nothing is disabled.
"""

import pytest

from e11_fixtures import (
    DEFAULT_RESOURCE,
    FROZEN_NOW,
    SERVER_A_ID,
    server_a_signing_keypair,
    trust_store_mapping,
)
from naive_control import (
    ALL_WEAKNESSES,
    NaiveControlClient,
    NaiveControlConfig,
    NaiveWeakness,
)
from qpriv_zta.clock import FrozenClock
from qpriv_zta.handshake import Server
from qpriv_zta.keypackage import SignedKeyPackage
from qpriv_zta.trust import TrustStore


@pytest.fixture
def clock() -> FrozenClock:
    return FrozenClock(FROZEN_NOW)


@pytest.fixture
def trust() -> TrustStore:
    return TrustStore(trust_store_mapping())


def test_default_config_removes_no_protection():
    config = NaiveControlConfig()
    assert config.disabled == frozenset()
    assert not any(config.disables(item) for item in NaiveWeakness)


def test_naive_config_disables_every_named_weakness():
    config = NaiveControlConfig.naive()
    assert config.disabled == ALL_WEAKNESSES
    assert all(config.disables(item) for item in NaiveWeakness)


def test_config_normalizes_sets_and_rejects_unknown_values():
    config = NaiveControlConfig({NaiveWeakness.SIGNATURE})
    assert config.disabled == frozenset({NaiveWeakness.SIGNATURE})

    with pytest.raises(ValueError):
        NaiveControlConfig({NaiveWeakness.SIGNATURE, "trust_pinning"})
    with pytest.raises(ValueError):
        NaiveControlConfig(NaiveWeakness.SIGNATURE)


def test_trust_weakness_requires_an_explicit_network_key(trust, clock):
    with pytest.raises(ValueError):
        NaiveControlClient(
            control=NaiveControlConfig({NaiveWeakness.TRUST_PINNING}),
            trust_store=trust,
            clock=clock,
        )


def test_default_control_client_matches_reference_behaviour(trust, clock):
    client = NaiveControlClient(trust_store=trust, clock=clock)
    server = Server(
        server_id=SERVER_A_ID,
        signing_keypair=server_a_signing_keypair(),
        clock=clock,
    )

    hello = client.create_client_hello(
        expected_server_id=SERVER_A_ID, resource=DEFAULT_RESOURCE
    )
    envelope = server.receive_client_hello(hello)
    assert SignedKeyPackage.decode(envelope).package().server_id == SERVER_A_ID

    client_message = client.receive_server_key_package(envelope)
    assert client.encapsulation_calls == 1
    result = server.receive_client_ciphertext(client_message)
    keys = client.receive_server_finished(result.server_finished_message)

    assert keys.transcript_hash == result.keys.transcript_hash
    assert not client.has_pending_session
    assert server.pending_sessions == 0
