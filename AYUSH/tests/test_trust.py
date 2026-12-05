"""P2 tests for the immutable pinned trust store."""

import json

import pytest

from e11_fixtures import (
    SERVER_A_ID,
    SERVER_B_ID,
    TRUST_STORE_PATH,
    server_a_signing_keypair,
    trust_store_mapping,
)
from qpriv_zta.crypto import SIG_PUBLIC_KEY_BYTES, signature_key_id
from qpriv_zta.errors import ProtocolRejection, Reason
from qpriv_zta.trust import TRUST_STORE_FORMAT, TrustStore


def make_store() -> TrustStore:
    return TrustStore(trust_store_mapping())


def test_lookup_returns_pinned_key_and_derived_id():
    store = make_store()
    keypair = server_a_signing_keypair()
    pinned = store.lookup(SERVER_A_ID)
    assert pinned.server_id == SERVER_A_ID
    assert pinned.public_key == keypair.public_key
    assert pinned.key_id == signature_key_id(keypair.public_key)
    assert store.server_ids == (SERVER_A_ID, SERVER_B_ID)
    assert len(store) == 2


def test_unknown_server_is_rejected():
    store = make_store()
    with pytest.raises(ProtocolRejection) as exc_info:
        store.lookup("server-unknown")
    assert exc_info.value.reason == str(Reason.UNKNOWN_SERVER)
    with pytest.raises(ProtocolRejection):
        store.lookup("")  # type: ignore[arg-type]


def test_empty_store_is_rejected():
    with pytest.raises(ProtocolRejection) as exc_info:
        TrustStore({})
    assert exc_info.value.reason == str(Reason.TRUST_STORE_INVALID)


@pytest.mark.parametrize("server_id", ["", "-bad", "bad id", "café", 1])
def test_invalid_server_ids_are_rejected(server_id):
    with pytest.raises(ProtocolRejection) as exc_info:
        TrustStore({server_id: server_a_signing_keypair().public_key})
    assert exc_info.value.reason == str(Reason.TRUST_STORE_INVALID)


def test_wrong_key_length_is_rejected():
    with pytest.raises(ProtocolRejection) as exc_info:
        TrustStore({SERVER_A_ID: b"\x00" * (SIG_PUBLIC_KEY_BYTES - 1)})
    assert exc_info.value.reason == str(Reason.TRUST_STORE_INVALID)


def test_non_bytes_key_is_rejected():
    with pytest.raises(ProtocolRejection):
        TrustStore({SERVER_A_ID: "00" * SIG_PUBLIC_KEY_BYTES})


def test_trust_store_is_runtime_immutable():
    store = make_store()
    truth = store.lookup(SERVER_A_ID)

    with pytest.raises(TypeError):
        store._pins[SERVER_A_ID] = truth  # type: ignore[index]
    with pytest.raises(AttributeError):
        store._pins = {}  # type: ignore[misc]
    with pytest.raises(AttributeError):
        store.extra = 1  # type: ignore[attr-defined]

    for method in ("add", "pin", "replace", "update", "remove", "set"):
        assert not hasattr(store, method)
    assert store.lookup(SERVER_A_ID).key_id == truth.key_id


def test_config_file_contains_only_public_keys():
    store = TrustStore.from_json_file(TRUST_STORE_PATH)
    assert store.server_ids == (SERVER_A_ID, SERVER_B_ID)
    assert store.lookup(SERVER_A_ID).public_key == (
        server_a_signing_keypair().public_key
    )

    raw = TRUST_STORE_PATH.read_text(encoding="utf-8").lower()
    assert "seed" not in raw
    assert "private" not in raw

    document = json.loads(TRUST_STORE_PATH.read_text(encoding="utf-8"))
    assert set(document) == {"format", "servers"}
    assert document["format"] == TRUST_STORE_FORMAT
    assert set(document["servers"]) == {SERVER_A_ID, SERVER_B_ID}
    for encoded in document["servers"].values():
        assert isinstance(encoded, str)
        assert len(encoded) == SIG_PUBLIC_KEY_BYTES * 2
        bytes.fromhex(encoded)


def test_config_rejects_extra_top_level_fields(tmp_path):
    document = json.loads(TRUST_STORE_PATH.read_text(encoding="utf-8"))
    document["private_seed"] = "00" * 32
    path = tmp_path / "trust.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ProtocolRejection) as exc_info:
        TrustStore.from_json_file(path)
    assert exc_info.value.reason == str(Reason.TRUST_STORE_INVALID)


def test_config_rejects_duplicate_json_keys(tmp_path):
    path = tmp_path / "trust.json"
    path.write_text(
        '{"format": "%s", "format": "%s", "servers": {}}'
        % (TRUST_STORE_FORMAT, TRUST_STORE_FORMAT),
        encoding="utf-8",
    )
    with pytest.raises(ProtocolRejection):
        TrustStore.from_json_file(path)


def test_config_rejects_wrong_format(tmp_path):
    document = json.loads(TRUST_STORE_PATH.read_text(encoding="utf-8"))
    document["format"] = "something-else"
    path = tmp_path / "trust.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ProtocolRejection):
        TrustStore.from_json_file(path)


def test_config_rejects_non_hex_or_short_key(tmp_path):
    document = {
        "format": TRUST_STORE_FORMAT,
        "servers": {SERVER_A_ID: "zz" * SIG_PUBLIC_KEY_BYTES},
    }
    path = tmp_path / "trust.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ProtocolRejection):
        TrustStore.from_json_file(path)

    document["servers"][SERVER_A_ID] = "00" * 10
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ProtocolRejection):
        TrustStore.from_json_file(path)


def test_missing_config_file_rejected(tmp_path):
    with pytest.raises(ProtocolRejection):
        TrustStore.from_json_file(tmp_path / "missing.json")
