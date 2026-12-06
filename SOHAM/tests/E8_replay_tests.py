"""Pytest replay tests for E8.

These tests exercise the real stateful verifier and the real snarkjs proof
backend. They are intentionally small; the 100-trial measurement matrix is run
by ``scripts/run_e8.py`` (or ``pytest`` with the full experiment script) and
writes ``results/raw/E8_replay.csv``.

No private witness or device secret is used or stored here.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from qpriv_zta.experiments.e8 import (
    base_request,
    build_challenge,
    load_config,
    load_packet,
    mutate_packet,
    mutate_request,
)
from qpriv_zta.paths import REPO_ROOT
from qpriv_zta.protocol.packet import packet_contains_private_material
from qpriv_zta.protocol.verifier import (
    STAGE_ACCEPTED,
    STAGE_CONSUMED,
    STAGE_EXPIRED,
    STAGE_MISSING_CHALLENGE_ID,
    STAGE_PACKET_COUNTER,
    STAGE_PACKET_EPOCH,
    STAGE_PRINCIPAL,
    STAGE_PROOF_INVALID,
    STAGE_PUBLIC_SIGNAL,
    STAGE_REQUEST_EPOCH,
    STAGE_REQUEST_RESOURCE,
    STAGE_REQUEST_SESSION,
    ChallengeStore,
    ProofVerifier,
    ReplayVerifier,
)


@pytest.fixture(scope="module")
def config():
    return load_config()


@pytest.fixture(scope="module")
def packet(config):
    return load_packet(config)


@pytest.fixture(scope="module")
def proof_verifier(config):
    try:
        verifier = ProofVerifier(
            REPO_ROOT / config["packet"]["verifier_script"],
            REPO_ROOT / config["packet"]["vk"],
            cwd=REPO_ROOT,
        )
    except Exception as exc:  # pragma: no cover - environment dependent
        pytest.skip(f"snarkjs proof backend unavailable: {exc}")
    try:
        yield verifier
    finally:
        verifier.close()


def _runtime(tmp_path: Path, packet, config, proof_verifier, *, expired: bool = False):
    store = ChallengeStore(tmp_path / "state.sqlite3")
    challenge = build_challenge(packet, config, expired=expired)
    store.add_challenge(challenge)
    verifier = ReplayVerifier(store, proof_verifier)
    return store, challenge, verifier, base_request(packet, config)


def test_packet_contains_only_public_material(packet) -> None:
    assert not packet_contains_private_material(packet)
    assert len(packet.public_signals) == 9
    serialized = packet.to_json().lower()
    for forbidden in (
        "w_prime",
        "witness",
        "helper_data",
        "codeword",
        "secret_hi",
        "secret_lo",
    ):
        assert forbidden not in serialized


def test_positive_control_accepts_and_consumes(
    tmp_path, packet, config, proof_verifier
) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    result = verifier.verify(packet, request)
    assert result.accepted
    assert result.stage == STAGE_ACCEPTED
    assert result.proof_verified
    assert store.consumed_count(challenge.nonce) == 1


def test_same_challenge_duplicate_rejected(
    tmp_path, packet, config, proof_verifier
) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    first = verifier.verify(packet, request)
    second = verifier.verify(packet, request)
    assert first.accepted
    assert not second.accepted
    assert second.stage == STAGE_CONSUMED
    assert store.consumed_count(challenge.nonce) == 1


def test_cross_session_rejected(tmp_path, packet, config, proof_verifier) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    result = verifier.verify(packet, mutate_request(request, "session_id"))
    assert not result.accepted
    assert result.stage == STAGE_REQUEST_SESSION
    assert store.consumed_count(challenge.nonce) == 0


def test_cross_resource_rejected(tmp_path, packet, config, proof_verifier) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    result = verifier.verify(packet, mutate_request(request, "resource_id"))
    assert not result.accepted
    assert result.stage == STAGE_REQUEST_RESOURCE
    assert store.consumed_count(challenge.nonce) == 0


def test_cross_epoch_rejected(tmp_path, packet, config, proof_verifier) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    result = verifier.verify(packet, mutate_request(request, "epoch"))
    assert not result.accepted
    assert result.stage == STAGE_REQUEST_EPOCH
    assert store.consumed_count(challenge.nonce) == 0


@pytest.mark.parametrize(
    "field", ["nonce", "session_id", "resource_id", "transcript_hi"]
)
def test_modified_public_signal_rejected(
    tmp_path, packet, config, proof_verifier, field
) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    result = verifier.verify(mutate_packet(packet, field), request)
    assert not result.accepted
    assert result.stage == STAGE_PUBLIC_SIGNAL
    assert store.consumed_count(challenge.nonce) == 0


def test_modified_epoch_rejected(tmp_path, packet, config, proof_verifier) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    result = verifier.verify(mutate_packet(packet, "epoch"), request)
    assert not result.accepted
    assert result.stage == STAGE_PACKET_EPOCH
    assert store.consumed_count(challenge.nonce) == 0


def test_modified_counter_rejected(tmp_path, packet, config, proof_verifier) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    result = verifier.verify(mutate_packet(packet, "counter"), request)
    assert not result.accepted
    assert result.stage == STAGE_PACKET_COUNTER
    assert store.consumed_count(challenge.nonce) == 0


def test_expired_challenge_rejected(
    tmp_path, packet, config, proof_verifier
) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier, expired=True
    )
    result = verifier.verify(packet, request)
    assert not result.accepted
    assert result.stage == STAGE_EXPIRED
    assert store.consumed_count(challenge.nonce) == 0


def test_missing_challenge_id_rejected(
    tmp_path, packet, config, proof_verifier
) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    result = verifier.verify(mutate_packet(packet, "challenge_id"), request)
    assert not result.accepted
    assert result.stage == STAGE_MISSING_CHALLENGE_ID
    assert store.consumed_count(challenge.nonce) == 0


def test_corrupted_proof_rejected(tmp_path, packet, config, proof_verifier) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    result = verifier.verify(mutate_packet(packet, "proof"), request)
    assert not result.accepted
    assert result.stage == STAGE_PROOF_INVALID
    assert store.consumed_count(challenge.nonce) == 0


def test_cross_user_rejected(tmp_path, packet, config, proof_verifier) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    result = verifier.verify(packet, mutate_request(request, "principal_id"))
    assert not result.accepted
    assert result.stage == STAGE_PRINCIPAL
    assert store.consumed_count(challenge.nonce) == 0


def test_atomic_nonce_consumption(tmp_path) -> None:
    store = ChallengeStore(tmp_path / "atomic.sqlite3")
    barrier = threading.Barrier(16)

    def consume(index: int) -> bool:
        barrier.wait()
        return store.consume("nonce-atomic", "challenge-atomic", f"packet-{index}")

    with ThreadPoolExecutor(max_workers=16) as pool:
        outcomes = list(pool.map(consume, range(16)))
    assert sum(outcomes) == 1
    assert store.consumed_count("nonce-atomic") == 1


def test_concurrent_duplicate_single_accept(
    tmp_path, packet, config, proof_verifier
) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    threads = 4
    barrier = threading.Barrier(threads)

    def submit():
        barrier.wait()
        return verifier.verify(packet, request)

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(submit) for _ in range(threads)]
        results = [future.result() for future in futures]

    assert sum(1 for result in results if result.accepted) == 1
    assert store.consumed_count(challenge.nonce) == 1
    assert all(
        result.stage == STAGE_CONSUMED for result in results if not result.accepted
    )


def test_duplicate_rejection_survives_restart(
    tmp_path, packet, config, proof_verifier
) -> None:
    store, challenge, verifier, request = _runtime(
        tmp_path, packet, config, proof_verifier
    )
    first = verifier.verify(packet, request)
    assert first.accepted

    restarted_store = ChallengeStore(store.path)
    restarted = ReplayVerifier(restarted_store, proof_verifier)
    second = restarted.verify(packet, request)
    assert not second.accepted
    assert second.stage == STAGE_CONSUMED
    assert restarted_store.consumed_count(challenge.nonce) == 1
