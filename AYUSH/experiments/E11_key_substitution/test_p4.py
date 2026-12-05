"""P4 functional tests: naive negative controls vs the protected reference.

Every scenario runs the same canonical attack payload against both
configurations. A naive PASS means the deliberately disabled protection was
successfully exploited; it is not a security success. A protected PASS means
the unchanged reference rejected the attack at the expected check with zero
client encapsulation.
"""

from __future__ import annotations

import inspect
import json

import pytest

import attacks
import naive_control
import p4_harness


@pytest.fixture(scope="session")
def evidence() -> dict:
    return p4_harness.run_all()


@pytest.fixture(scope="session")
def results(evidence: dict) -> dict[str, dict]:
    return {item["test_id"]: item for item in evidence["tests"]}


def test_harness_is_in_process_and_isolated():
    source = inspect.getsource(p4_harness)
    assert "import socket" not in source
    assert "import ssl" not in source
    assert "asyncio" not in source
    assert "naive_control" in source

    reference_source = inspect.getsource(naive_control)
    assert "deliberately insecure" in reference_source.lower()
    assert "qpriv-zta e11 reference protocol" in reference_source.lower()

    import qpriv_zta.handshake as reference_handshake

    assert "naive_control" not in inspect.getsource(reference_handshake)


def test_evidence_schema_and_all_scenarios_pass(evidence, results):
    assert evidence["phase"] == "P4"
    assert evidence["summary"] == {
        "all_passed": True,
        "passed": 23,
        "failed": 0,
        "total": 23,
    }
    required = {
        "test_id",
        "attack",
        "protection_tested",
        "config_id",
        "disabled_protections",
        "naive",
        "protected",
        "status",
    }
    for item in evidence["tests"]:
        assert required <= set(item)
        assert item["status"] == "PASS"
        assert item["config_id"]
        assert isinstance(item["disabled_protections"], list)
        assert item["protected"]["status"] == "PASS"
        assert item["naive"]["status"] == "PASS"
    assert len(results) == 23


def test_only_n8_disables_the_full_configuration(evidence, results):
    all_weaknesses = {
        item.value for item in naive_control.NaiveControlConfig.naive().disabled
    }
    for item in evidence["tests"]:
        disabled = set(item["disabled_protections"])
        if item["test_id"] == "N8":
            assert disabled == all_weaknesses
        else:
            assert disabled < all_weaknesses
            assert len(disabled) <= 2


def test_n1_kem_public_key_substitution(results):
    t2 = results["T2"]
    assert t2["protected"]["rejection_reason"] == "signature_invalid"
    assert t2["protected"]["encapsulation_delta"] == 0
    assert t2["naive"]["accepted"] is True
    assert t2["naive"]["encapsulation_delta"] == 1
    assert t2["naive"]["attacker_session_established"] is False
    assert set(t2["disabled_protections"]) == {"signature", "kem_key_id"}

    t3 = results["T3"]
    assert t3["protected"]["rejection_reason"] == "signature_invalid"
    assert t3["protected"]["encapsulation_delta"] == 0
    assert t3["naive"]["accepted"] is True
    completion = t3["naive"]["attacker_completion"]
    assert completion["attacker_decapsulation_succeeded"] is True
    assert completion["attacker_keys_match_client"] is True
    assert completion["client_accepted_server_finished"] is True
    assert t3["naive"]["attacker_session_established"] is True
    assert t3["disabled_protections"] == ["signature"]


def test_n2_verification_key_substitution(results):
    for test_id in ("T4", "T5"):
        item = results[test_id]
        assert item["protected"]["rejection_reason"] == "signature_invalid"
        assert item["protected"]["encapsulation_delta"] == 0
        assert item["naive"]["accepted"] is True
        assert item["naive"]["encapsulation_delta"] == 1
        completion = item["naive"]["attacker_completion"]
        assert completion["attacker_decapsulation_succeeded"] is True
        assert completion["attacker_keys_match_client"] is True
        assert item["naive"]["attacker_session_established"] is True
        assert item["disabled_protections"] == ["trust_pinning"]


def test_n3_server_identity_substitution(results):
    t6 = results["T6"]
    assert t6["protected"]["rejection_reason"] == "identity_mismatch"
    assert t6["protected"]["encapsulation_delta"] == 0
    assert t6["naive"]["accepted"] is True
    assert t6["naive"]["encapsulation_delta"] == 1
    assert t6["naive"]["attacker_session_established"] is False
    assert t6["disabled_protections"] == ["identity_binding"]


def test_n4_algorithm_and_version_policy(results):
    for test_id in ("T7a", "T7b"):
        item = results[test_id]
        assert item["protected"]["rejection_reason"] == "suite_not_allowed"
        assert item["protected"]["encapsulation_delta"] == 0
        assert item["naive"]["accepted"] is True
        assert item["naive"]["encapsulation_delta"] == 1
        assert item["disabled_protections"] == ["suite_policy"]
        assert any(
            "No ML-KEM-512" in note or "No ML-KEM-1024" in note
            for note in item["notes"]
        )

    t7c = results["T7c"]
    assert (
        t7c["protected"]["rejection_reason"]
        == "protocol_version_mismatch"
    )
    assert t7c["protected"]["encapsulation_delta"] == 0
    assert t7c["naive"]["accepted"] is True
    assert t7c["naive"]["encapsulation_delta"] == 1
    assert t7c["disabled_protections"] == ["version_policy"]


def test_n5_signed_metadata_binding(results):
    expected = {
        "T8a": ("key_id_mismatch", ["kem_key_id"]),
        "T8b": ("suite_not_allowed", ["suite_policy"]),
        "T8c": ("identity_mismatch", ["identity_binding"]),
        "T8d": ("protocol_version_mismatch", ["version_policy"]),
        "T8e": ("expired", ["freshness"]),
        "T8f": ("epoch_not_allowed", ["epoch_policy"]),
        "T8g": ("resource_mismatch", ["resource_binding"]),
    }
    for test_id, (reason, disabled) in expected.items():
        item = results[test_id]
        assert item["protected"]["rejection_reason"] == reason
        assert item["protected"]["encapsulation_delta"] == 0
        assert item["naive"]["accepted"] is True
        assert item["naive"]["encapsulation_delta"] == 1
        assert item["disabled_protections"] == disabled


def test_n6_replay_freshness_and_consumed_state(results):
    t9a = results["T9a"]
    assert t9a["protected"]["rejection_reason"] == "session_mismatch"
    assert t9a["protected"]["encapsulation_delta"] == 0
    assert t9a["naive"]["accepted"] is True
    assert t9a["naive"]["encapsulation_delta"] == 1
    assert t9a["disabled_protections"] == ["session_binding"]

    t9b = results["T9b"]
    assert t9b["protected"]["rejection_reason"] == "expired"
    assert t9b["protected"]["encapsulation_delta"] == 0
    assert t9b["naive"]["accepted"] is True
    assert t9b["naive"]["encapsulation_delta"] == 1
    assert t9b["disabled_protections"] == ["freshness"]

    t9c = results["T9c"]
    assert t9c["protected"]["first"]["accepted"] is True
    assert t9c["protected"]["second"]["reason"] == "session_consumed"
    assert t9c["naive"]["first"]["accepted"] is True
    assert t9c["naive"]["second"]["accepted"] is True
    assert t9c["naive"]["attack_success"] is True
    assert t9c["disabled_protections"] == ["consumed_state"]

    t9d = results["T9d"]
    assert t9d["protected"]["first"]["reason"] == "session_expired"
    assert t9d["naive"]["first"]["accepted"] is True
    assert t9d["naive"]["attack_success"] is True
    assert t9d["disabled_protections"] == ["server_freshness"]

    t9e = results["T9e"]
    assert t9e["protected"]["second"]["reason"] == "no_pending_session"
    assert t9e["protected"]["second"]["encapsulation_delta"] == 0
    assert t9e["naive"]["second"]["accepted"] is True
    assert t9e["naive"]["second"]["encapsulation_delta"] == 1
    assert t9e["disabled_protections"] == ["client_consumed_state"]


def test_n7_resource_and_session_binding(results):
    t10a = results["T10a"]
    assert t10a["protected"]["rejection_reason"] == "resource_mismatch"
    assert t10a["protected"]["encapsulation_delta"] == 0
    assert t10a["naive"]["accepted"] is True
    assert t10a["naive"]["encapsulation_delta"] == 1
    assert t10a["disabled_protections"] == ["resource_binding"]

    t10b = results["T10b"]
    assert t10b["protected"]["rejection_reason"] == "session_mismatch"
    assert t10b["protected"]["encapsulation_delta"] == 0
    assert t10b["naive"]["accepted"] is True
    assert t10b["naive"]["encapsulation_delta"] == 1
    assert t10b["disabled_protections"] == ["session_binding"]


def test_n8_fully_weakened_aggregate(results):
    n8 = results["N8"]
    assert n8["protected"]["rejection_reason"] == "signature_invalid"
    assert n8["protected"]["encapsulation_delta"] == 0
    assert n8["naive"]["accepted"] is True
    assert n8["naive"]["encapsulation_delta"] == 1
    completion = n8["naive"]["attacker_completion"]
    assert completion["attacker_decapsulation_succeeded"] is True
    assert completion["attacker_keys_match_client"] is True
    assert n8["naive"]["attacker_session_established"] is True
    assert len(n8["disabled_protections"]) == len(
        naive_control.NaiveControlConfig.naive().disabled
    )


def test_server_side_cases_record_separate_payload_hashes(results):
    for test_id in ("T9c", "T9d"):
        item = results[test_id]
        assert item["same_payload_for_both"] is False
        assert item["same_attack_transformation"] is True
        assert item["protected"]["ciphertext_sha256"]
        assert item["naive"]["ciphertext_sha256"]


def test_no_secret_material_in_evidence(evidence):
    text = json.dumps(evidence, sort_keys=True)
    forbidden = (
        "shared_secret",
        "private_key",
        "secret_key",
        "confirmation_tag",
        "kem_ciphertext",
        "client_finished_tag",
        "server_finished_tag",
        '"seed"',
    )
    for token in forbidden:
        assert token not in text
    assert "attacker_keys_match_client" in text
    assert "attacker_decapsulation_succeeded" in text


def test_p4_does_not_run_p5_trials(evidence):
    assert "trials" not in evidence
    assert "trial_count" not in evidence
    assert evidence["summary"]["total"] == 23
