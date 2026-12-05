"""P3 tests: in-process attack harness for T1-T10 and supplementary integrity.

Each test asserts the *expected* behaviour of the protected protocol, not merely
that some exception occurred. In particular, every client-side rejection must
leave the encapsulation counter at zero, and the recorded reason must match the
specific protection that was supposed to fire.
"""

from __future__ import annotations

import inspect
import json

import pytest

import attacks


@pytest.fixture(scope="session")
def evidence() -> dict:
    return attacks.run_all()


@pytest.fixture(scope="session")
def results(evidence: dict) -> dict[str, dict]:
    return {item["test_id"]: item for item in evidence["tests"]}


def test_harness_is_in_process_and_does_not_use_naive_control():
    source = inspect.getsource(attacks)
    assert "import naive_control" not in source
    assert "from naive_control" not in source
    assert "import socket" not in source
    assert "import ssl" not in source
    assert "asyncio" not in source


def test_t1_legitimate_handshake(results):
    result = results["T1"]
    assert result["status"] == "PASS"
    assert result["actual_outcome"] == "accepted"
    assert result["encapsulation_calls"] == 1
    assert result["encapsulation_invoked"] is True
    assert result["transcript_hash_match"] is True
    assert all(result["derived_key_equality"].values())
    assert result["distinct_derived_keys"] is True
    assert all(length == 32 for length in result["derived_key_lengths"].values())
    assert result["client_confirmation_verified_by_server"] is True
    assert result["server_confirmation_verified_by_client"] is True
    assert result["client_pending_after_success"] is False
    assert result["server_pending_after_success"] == 0


def test_t2_kem_key_byte_flip_retained_signature(results):
    result = results["T2"]
    assert result["status"] == "PASS"
    assert result["rejection_reason"] == "signature_invalid"
    assert result["signature_validation_reached"] is True
    assert result["policy_validation_reached"] is False
    assert result["encapsulation_delta"] == 0
    assert result["encapsulation_invoked"] is False
    assert result["attacker_session_established"] is False
    assert result["cleanup"]["client_pending_after"] is False
    assert result["cleanup"]["server_pending_after"] == 0


def test_t3_attacker_kem_key_retained_signature(results):
    result = results["T3"]
    assert result["status"] == "PASS"
    assert result["rejection_reason"] == "signature_invalid"
    assert result["signature_validation_reached"] is True
    assert result["encapsulation_delta"] == 0
    assert result["attacker_session_established"] is False
    assert result["attacker_kem_key_is_valid_mlkem768"] is True
    assert result["cleanup"]["server_pending_after"] == 0


def test_t4_attacker_signature_over_substituted_package(results):
    result = results["T4"]
    assert result["status"] == "PASS"
    assert result["rejection_reason"] == "signature_invalid"
    assert result["signature_validation_reached"] is True
    assert result["encapsulation_delta"] == 0
    assert result["pinned_trust_anchor_unchanged"] is True
    assert result["attacker_session_established"] is False


def test_t5_network_supplied_verification_key(results):
    result = results["T5"]
    assert result["status"] == "PASS"
    assert result["rejection_reason"] == "signature_invalid"
    assert result["network_update_supplied"] is True
    assert result["network_update_accepted"] is False
    assert result["trust_store_immutable"] is True
    assert result["trust_anchor_unchanged"] is True
    assert result["encapsulation_delta"] == 0
    assert result["attacker_session_established"] is False


def test_t6_cross_server_package(results):
    result = results["T6"]
    assert result["status"] == "PASS"
    cases = {case["case"]: case for case in result["cases"]}
    genuine = cases[
        "genuine server-a package delivered to a server-b client"
    ]
    assert genuine["reason"] == "signature_invalid"
    assert genuine["pin_isolation"] is True
    assert genuine["encapsulation_delta"] == 0
    identity = cases[
        "server-b-signed package claiming server-a identity"
    ]
    assert identity["reason"] == "identity_mismatch"
    assert identity["signature_validation_passed"] is True
    assert identity["encapsulation_delta"] == 0
    assert result["identity_mismatch_reached"] is True
    assert all(case["status"] == "PASS" for case in result["cases"])


def test_t7_suite_substitution(results):
    result = results["T7"]
    assert result["status"] == "PASS"
    assert result["fallback_attempted"] is False
    cases = {case["case"]: case for case in result["cases"]}
    retained = cases["ML-KEM-512 identifier with original signature"]
    assert retained["reason"] == "signature_invalid"
    assert retained["encapsulation_delta"] == 0
    for name in (
        "validly signed ML-KEM-512 identifier",
        "validly signed ML-KEM-1024 identifier",
    ):
        case = cases[name]
        assert case["reason"] == "suite_not_allowed"
        assert case["signature_validation_passed"] is True
        assert case["policy_validation_reached"] is True
        assert case["encapsulation_delta"] == 0
    assert all(case["status"] == "PASS" for case in result["cases"])


def test_t8_all_thirteen_fields(results):
    result = results["T8"]
    assert result["status"] == "PASS"
    assert result["fields_tested"] == 13
    assert result["retained_signature_rejections"] == 13
    assert result["trusted_signer_rejections"] == 13
    for case in result["field_cases"]:
        assert case["status"] == "PASS", case
        assert case["retained_signature"]["reason"] == "signature_invalid"
        assert case["retained_signature"]["encapsulation_delta"] == 0
        trusted = case["trusted_signer"]
        assert trusted["reason"] == trusted["expected_reason"], case
        assert trusted["signature_validation_passed"] is True, case
        assert trusted["encapsulation_delta"] == 0, case
        assert trusted["cleanup"]["server_pending_after"] == 0, case


def test_t9_replay_and_consumed_state(results):
    result = results["T9"]
    assert result["status"] == "PASS"
    cases = {case["case"]: case for case in result["cases"]}
    assert cases["old signed package in a new client session"]["reason"] == (
        "session_mismatch"
    )
    assert cases["expired signed package via injectable clock"]["reason"] == (
        "expired"
    )
    assert cases[
        "replayed client ciphertext after server consumption"
    ]["reason"] == "session_consumed"
    assert cases[
        "second key package in the same client session"
    ]["reason"] == "no_pending_session"
    for case in result["cases"]:
        assert case["status"] == "PASS", case
        if "encapsulation_delta" in case:
            assert case["encapsulation_delta"] == 0, case


def test_t10_cross_session_resource_matrix(results):
    result = results["T10"]
    assert result["status"] == "PASS"
    cases = {case["case"]: case for case in result["cases"]}
    assert cases["A/A (legitimate baseline)"]["actual"] == "accepted"
    assert cases[
        "B/A (server-b package, client expects A/resource A)"
    ]["reason"] == "signature_invalid"
    ab = cases["A/B (trusted A signer, victim session, resource B)"]
    assert ab["reason"] == "resource_mismatch"
    assert ab["signature_validation_passed"] is True
    assert cases["B/B (server-b package and resource B)"]["reason"] == (
        "signature_invalid"
    )
    assert cases[
        "A/A' (same server/resource, different session)"
    ]["reason"] == "session_mismatch"
    assert len(result["non_applicable"]) == 3
    for case in result["cases"]:
        assert case["status"] == "PASS", case
        if "encapsulation_delta" in case:
            assert case["encapsulation_delta"] == 0, case


def test_s1_tampered_kem_ciphertext(results):
    result = results["S1"]
    assert result["status"] == "PASS"
    assert result["rejection_reason"] in {
        "confirmation_failed",
        "ciphertext_invalid",
    }
    assert result["server_pending_after_failure"] == 0
    assert result["server_finished_issued"] is False


def test_s2_tampered_client_tag(results):
    result = results["S2"]
    assert result["status"] == "PASS"
    assert result["rejection_reason"] == "confirmation_failed"
    assert result["server_pending_after_failure"] == 0
    assert result["server_finished_issued"] is False


def test_s3_tampered_server_tag(results):
    result = results["S3"]
    assert result["status"] == "PASS"
    assert result["rejection_reason"] == "confirmation_failed"
    assert result["client_pending_after_failure"] is False


def test_s4_replayed_server_confirmation(results):
    result = results["S4"]
    assert result["status"] == "PASS"
    assert result["first_confirmation_accepted"] is True
    assert result["replay_rejected"] is True
    assert result["rejection_reason"] == "no_pending_session"


def test_s5_consumed_server_session_reuse(results):
    result = results["S5"]
    assert result["status"] == "PASS"
    assert result["rejection_reason"] == "session_consumed"
    assert result["server_pending_after_replay"] == 0
    assert result["second_server_finished_issued"] is False


def test_evidence_summary_and_no_secret_fields(evidence):
    summary = evidence["summary"]
    assert summary == {
        "total": 15,
        "passed": 15,
        "failed": 0,
        "all_passed": True,
    }
    assert evidence["harness"].startswith("in-process")
    assert "naive_control.py is not imported" in " ".join(evidence["notes"])

    forbidden = {
        "private_key",
        "secret_key",
        "shared_secret",
        "session_key",
        "confirmation_tag",
        "seed",
        "client_finished",
        "server_finished",
        "kem_ciphertext",
    }

    def collect_keys(value):
        if isinstance(value, dict):
            for key, item in value.items():
                yield key
                yield from collect_keys(item)
        elif isinstance(value, list):
            for item in value:
                yield from collect_keys(item)

    assert forbidden.isdisjoint(set(collect_keys(evidence)))
    # Serialisation must also succeed without exposing a non-JSON object.
    json.dumps(evidence)
