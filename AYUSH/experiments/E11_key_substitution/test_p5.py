"""P5 functional and evidence-consistency tests.

These tests verify that the P5 harness reuses the P4 scenario definitions and
attack transformations, that fresh session material is generated per trial,
that the protected reference still rejects every attack, and that the naive
controls are exploited only where their named protection is disabled.

When the generated P5 artefacts are present, the tests also verify that every
aggregate count in ``P5_evidence.json`` is derivable from the raw JSONL trial
evidence and that no secret values were written.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path

import pytest

import naive_control
import p4_harness
import p5_harness

EXPERIMENT_DIR = Path(__file__).resolve().parent
REPO_ROOT = EXPERIMENT_DIR.parents[1]
EVIDENCE_PATH = EXPERIMENT_DIR / "P5_evidence.json"
RAW_PATH = EXPERIMENT_DIR / "results" / "raw" / "P5_trials.jsonl"

EXPECTED_SCENARIO_IDS = [
    "T2",
    "T3",
    "T4",
    "T5",
    "T6",
    "T7a",
    "T7b",
    "T7c",
    "T8a",
    "T8b",
    "T8c",
    "T8d",
    "T8e",
    "T8f",
    "T8g",
    "T9a",
    "T9b",
    "T9c",
    "T9d",
    "T9e",
    "T10a",
    "T10b",
    "N8",
]

REQUIRED_SIDE_FIELDS = {
    "client_accept",
    "server_accept",
    "signature_verification_result",
    "policy_validation_result",
    "encapsulation_invocation_count",
    "attacker_decapsulation_success",
    "attacker_shared_secret_match_boolean",
    "authenticated_session_established",
    "key_confirmation_result",
    "replay_accepted",
    "cleanup_success",
    "rejection_reason",
    "expected_outcome",
    "actual_outcome",
    "status",
}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def p4_results() -> dict[str, dict]:
    return {
        item["test_id"]: item
        for item in p4_harness.run_all()["tests"]
    }


@pytest.fixture(scope="session")
def smoke() -> tuple[dict, list[dict]]:
    return p5_harness.run_all(trials_per_scenario=1)


@pytest.fixture(scope="session")
def smoke_by_id(smoke) -> dict[str, dict]:
    return {record["scenario_id"]: record for record in smoke[1]}


@pytest.fixture(scope="session")
def smoke_scenarios(smoke) -> dict[str, dict]:
    return {
        scenario["scenario_id"]: scenario
        for scenario in smoke[0]["scenarios"]
    }


@pytest.fixture(scope="session")
def generated() -> tuple[dict, list[dict], str] | None:
    if not EVIDENCE_PATH.exists() or not RAW_PATH.exists():
        return None
    evidence = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
    raw_text = RAW_PATH.read_text(encoding="utf-8")
    records = [
        json.loads(line)
        for line in raw_text.splitlines()
        if line.strip()
    ]
    return evidence, records, raw_text


# ---------------------------------------------------------------------------
# Scenario parity with P4
# ---------------------------------------------------------------------------


def test_p5_has_the_same_23_scenarios_as_p4(p4_results):
    specs = p5_harness.SCENARIOS
    assert len(specs) == 23
    assert [spec.scenario_id for spec in specs] == EXPECTED_SCENARIO_IDS
    assert set(EXPECTED_SCENARIO_IDS) == set(p4_results)

    for spec in specs:
        p4 = p4_results[spec.scenario_id]
        assert spec.attack == p4["attack"]
        assert spec.protection_tested == p4["protection_tested"]
        assert spec.config_id == p4["config_id"]
        assert sorted(
            weakness.value for weakness in spec.weaknesses
        ) == sorted(p4["disabled_protections"])


def test_only_n8_disables_the_full_configuration():
    all_weaknesses = set(
        naive_control.NaiveControlConfig.naive().disabled
    )
    for spec in p5_harness.SCENARIOS:
        disabled = set(spec.weaknesses)
        if spec.scenario_id == "N8":
            assert disabled == all_weaknesses
        else:
            assert disabled < all_weaknesses
            assert len(disabled) <= 2


def test_p5_reuses_the_p3_p4_transformations():
    source = inspect.getsource(p5_harness)
    assert "import attacks" in source
    assert "from p4_harness import" in source
    # The P5 module must not define its own byte-level KEM/signature logic.
    assert "def replace_kem_key" not in source
    assert "def resign(" not in source
    assert "def flip_kem_public_key" not in source


# ---------------------------------------------------------------------------
# Functional smoke coverage
# ---------------------------------------------------------------------------


def test_smoke_all_23_scenarios_execute(smoke):
    evidence, records = smoke
    assert evidence["phase"] == "P5"
    assert evidence["summary"]["scenarios"] == 23
    assert evidence["summary"]["trials_per_scenario"] == 1
    assert evidence["summary"]["total_trials"] == 23
    assert len(records) == 23

    for record in records:
        assert record["trial_id"] == (
            f"{record['scenario_id']}-0001"
        )
        assert record["configuration_ids"]["protected"] == (
            p5_harness.PROTECTED_CONFIG_ID
        )
        assert record["protected"]["status"] == "PASS"
        for side in ("protected", "naive"):
            assert REQUIRED_SIDE_FIELDS <= set(record[side])
            assert record[side]["cleanup_success"] is True
            assert record[side]["expected_outcome"]
            assert record[side]["actual_outcome"]

        if record["status"] != "PASS":
            # The only known payload-dependent variation is T2: a byte flip
            # can corrupt the ML-KEM encoding, which the naive control still
            # checks because only signature and key-ID checks are disabled.
            assert record["scenario_id"] == "T2"
            assert record["naive"]["rejection_reason"] == (
                "kem_key_invalid"
            )
            assert record["naive"]["encapsulation_invocation_count"] == 0

    assert sum(
        1 for record in records if record["status"] == "PASS"
    ) >= 22


def test_fresh_session_ids_and_nonces_per_trial():
    evidence, records = p5_harness.run_all(trials_per_scenario=2)
    assert evidence["summary"]["total_trials"] == 46

    session_hashes = [r["session_id_sha256"] for r in records]
    nonce_hashes = [r["client_nonce_sha256"] for r in records]
    trial_ids = [r["trial_id"] for r in records]

    assert len(set(session_hashes)) == len(records)
    assert len(set(nonce_hashes)) == len(records)
    assert len(set(trial_ids)) == len(records)

    for record in records:
        assert len(record["session_id_sha256"]) == 64
        assert len(record["client_nonce_sha256"]) == 64
        if record["alternate_session_id_sha256"] is not None:
            assert len(record["alternate_session_id_sha256"]) == 64
            assert len(record["alternate_client_nonce_sha256"]) == 64
            assert (
                record["alternate_session_id_sha256"]
                != record["session_id_sha256"]
            )


# ---------------------------------------------------------------------------
# Classification rules
# ---------------------------------------------------------------------------


def test_t2_does_not_claim_attacker_decapsulation(smoke_by_id):
    t2 = smoke_by_id["T2"]
    naive = t2["naive"]
    if naive["accepted_for_stats"]:
        assert naive["encapsulation_invocation_count"] == 1
    else:
        # A byte flip can corrupt the ML-KEM encoding; the naive control
        # still runs the encoding check because only signature and key-ID
        # checks are disabled for T2.
        assert naive["rejection_reason"] == "kem_key_invalid"
        assert naive["encapsulation_invocation_count"] == 0
    assert naive["attacker_decapsulation_success"] is None
    assert naive["attacker_shared_secret_match_boolean"] is None
    assert naive["authenticated_session_established"] is False


def test_t3_demonstrates_real_attacker_decapsulation(smoke_by_id):
    t3 = smoke_by_id["T3"]
    assert t3["naive"]["accepted_for_stats"] is True
    assert t3["naive"]["attacker_decapsulation_success"] is True
    assert t3["naive"]["attacker_shared_secret_match_boolean"] is True
    assert t3["naive"]["authenticated_session_established"] is True
    assert t3["naive"]["key_confirmation_result"] is True


def test_signature_and_trust_anchor_cases_show_decapsulation(
    smoke_by_id,
):
    for scenario_id in ("T4", "T5", "N8"):
        item = smoke_by_id[scenario_id]
        assert item["naive"]["accepted_for_stats"] is True
        assert item["naive"]["attacker_decapsulation_success"] is True
        assert (
            item["naive"]["attacker_shared_secret_match_boolean"]
            is True
        )
        assert (
            item["naive"]["authenticated_session_established"] is True
        )


def test_t7_is_identifier_only(smoke_by_id, smoke_scenarios):
    for scenario_id in ("T7a", "T7b"):
        item = smoke_by_id[scenario_id]
        assert "identifier" in item["attack_name"]
        assert item["protected"]["rejection_reason"] == (
            "suite_not_allowed"
        )
        assert item["naive"]["accepted_for_stats"] is True
        assert item["naive"]["encapsulation_invocation_count"] == 1
        assert any(
            "no ML-KEM-512 or ML-KEM-1024 cryptographic operation"
            in note
            for note in smoke_scenarios[scenario_id]["notes"]
        )


def test_t9_replay_cases_are_measured_separately(smoke_by_id):
    t9c = smoke_by_id["T9c"]
    assert t9c["protected"]["server_accept"] is True
    assert t9c["protected"]["replay_accepted"] is False
    assert t9c["protected"]["rejection_reason"] == "session_consumed"
    assert t9c["naive"]["server_accept"] is True
    assert t9c["naive"]["replay_accepted"] is True

    t9d = smoke_by_id["T9d"]
    assert t9d["protected"]["server_accept"] is False
    assert t9d["protected"]["rejection_reason"] == "session_expired"
    assert t9d["naive"]["server_accept"] is True
    assert t9d["naive"]["replay_accepted"] is None

    t9e = smoke_by_id["T9e"]
    assert t9e["protected"]["client_accept"] is True
    assert t9e["protected"]["replay_accepted"] is False
    assert t9e["protected"]["rejection_reason"] == (
        "no_pending_session"
    )
    assert t9e["protected"]["encapsulation_invocation_count"] == 0
    assert t9e["naive"]["client_accept"] is True
    assert t9e["naive"]["replay_accepted"] is True
    assert t9e["naive"]["encapsulation_invocation_count"] == 1


def test_protected_never_encapsulates_on_client_package_rejection(smoke):
    _, records = smoke
    for record in records:
        if record["scenario_id"] in {"T9c", "T9d", "T9e"}:
            continue
        protected = record["protected"]
        if protected["accepted_for_stats"] is False:
            assert protected["encapsulation_invocation_count"] == 0


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------


def test_wilson_interval_properties():
    assert p5_harness.wilson_interval(0, 0) == (0.0, 0.0)

    low, high = p5_harness.wilson_interval(0, 100)
    assert low == 0.0
    assert high == pytest.approx(0.036994, abs=1e-5)

    low, high = p5_harness.wilson_interval(100, 100)
    assert low == pytest.approx(0.963006, abs=1e-5)
    assert high == 1.0

    low, high = p5_harness.wilson_interval(50, 100)
    assert low == pytest.approx(0.403832, abs=1e-5)
    assert high == pytest.approx(0.596168, abs=1e-5)
    assert low < 0.5 < high


# ---------------------------------------------------------------------------
# Generated-evidence consistency
# ---------------------------------------------------------------------------


def test_generated_evidence_has_planned_trial_counts(generated):
    if generated is None:
        pytest.skip("P5 evidence has not been generated")
    evidence, records, raw_text = generated

    assert evidence["phase"] == "P5"
    assert evidence["summary"]["scenarios"] == 23
    assert evidence["summary"]["trials_per_scenario"] == 100
    assert evidence["summary"]["total_trials"] == 2300
    assert len(records) == 2300
    # Hash the exact on-disk bytes, not a newline-normalised read.
    assert hashlib.sha256(RAW_PATH.read_bytes()).hexdigest() == (
        evidence["raw_trials_sha256"]
    )

    unexpected = [
        record for record in records if record["status"] != "PASS"
    ]
    assert evidence["summary"]["unexpected_trials"] == len(unexpected)
    assert evidence["summary"]["all_expected"] == (not unexpected)
    assert evidence["summary"]["protected_unexpected"] == 0
    assert evidence["summary"]["naive_unexpected"] == len(unexpected)

    # The only documented unexpected outcome is a T2 byte flip that corrupts
    # the ML-KEM encoding. The naive control still checks the encoding because
    # T2 disables only the signature and KEM key-ID checks.
    for record in unexpected:
        assert record["scenario_id"] == "T2"
        assert record["protected"]["status"] == "PASS"
        assert record["naive"]["status"] == "FAIL"
        assert record["naive"]["rejection_reason"] == "kem_key_invalid"
        assert record["naive"]["encapsulation_invocation_count"] == 0
        assert record["naive"]["attacker_decapsulation_success"] is None
        assert (
            record["naive"]["attacker_shared_secret_match_boolean"]
            is None
        )

    t2_scenario = next(
        scenario
        for scenario in evidence["scenarios"]
        if scenario["scenario_id"] == "T2"
    )
    assert t2_scenario["protected"]["accepted"] == 0
    assert t2_scenario["protected"]["rejection_reasons"] == {
        "signature_invalid": 100
    }
    assert t2_scenario["naive"]["trials"] == 100
    assert (
        t2_scenario["naive"]["accepted"]
        + t2_scenario["naive"]["rejected"]
        == 100
    )
    assert set(t2_scenario["naive"]["rejection_reasons"]) <= {
        "kem_key_invalid"
    }
    assert (
        t2_scenario["naive"][
            "attacker_decapsulation_success_count"
        ]
        == 0
    )
    assert any(
        "kem_key_invalid" in note for note in t2_scenario["notes"]
    )


def test_aggregate_counts_are_derivable_from_raw_trials(generated):
    if generated is None:
        pytest.skip("P5 evidence has not been generated")
    evidence, records, _ = generated

    by_scenario: dict[str, list[dict]] = {}
    for record in records:
        by_scenario.setdefault(record["scenario_id"], []).append(
            record
        )

    assert set(by_scenario) == {
        scenario["scenario_id"] for scenario in evidence["scenarios"]
    }

    for scenario in evidence["scenarios"]:
        scenario_id = scenario["scenario_id"]
        trials = by_scenario[scenario_id]
        assert len(trials) == 100
        for side in ("protected", "naive"):
            accepted = sum(
                1
                for trial in trials
                if trial[side]["accepted_for_stats"]
            )
            unexpected = sum(
                1
                for trial in trials
                if trial[side]["status"] != "PASS"
            )
            assert scenario[side]["trials"] == 100
            assert scenario[side]["accepted"] == accepted
            assert scenario[side]["rejected"] == 100 - accepted
            assert scenario[side]["unexpected"] == unexpected
            assert scenario[side]["expected_observed"] == (
                100 - unexpected
            )

    for side in ("protected", "naive"):
        accepted = sum(
            1
            for record in records
            if record[side]["accepted_for_stats"]
        )
        rejected = 2300 - accepted
        unexpected = sum(
            1
            for record in records
            if record[side]["status"] != "PASS"
        )
        assert evidence[side]["trials"] == 2300
        assert evidence[side]["accepted"] == accepted
        assert evidence[side]["rejected"] == rejected
        assert evidence[side]["unexpected"] == unexpected
        assert evidence[side]["acceptance_frequency"] == pytest.approx(
            accepted / 2300, abs=1e-6
        )
        assert evidence[side]["rejection_frequency"] == pytest.approx(
            rejected / 2300, abs=1e-6
        )


def test_confidence_intervals_are_present_and_valid(generated):
    if generated is None:
        pytest.skip("P5 evidence has not been generated")
    evidence, _, _ = generated

    for side in ("protected", "naive"):
        low, high = evidence[side]["acceptance_wilson_95"]
        assert 0.0 <= low <= high <= 1.0
        low, high = evidence[side]["rejection_wilson_95"]
        assert 0.0 <= low <= high <= 1.0

    for scenario in evidence["scenarios"]:
        for side in ("protected", "naive"):
            low, high = scenario[side]["acceptance_wilson_95"]
            assert 0.0 <= low <= high <= 1.0


def test_source_hashes_in_evidence_match_current_files(generated):
    if generated is None:
        pytest.skip("P5 evidence has not been generated")
    evidence, _, _ = generated

    required = (
        "experiments/E11_key_substitution/p5_harness.py",
        "experiments/E11_key_substitution/attacks.py",
        "experiments/E11_key_substitution/naive_control.py",
        "experiments/E11_key_substitution/p4_harness.py",
        "src/qpriv_zta/handshake.py",
        "src/qpriv_zta/keypackage.py",
    )
    for name in required:
        path = REPO_ROOT / name
        assert name in evidence["source_sha256"]
        assert evidence["source_sha256"][name] == hashlib.sha256(
            path.read_bytes()
        ).hexdigest()

    assert set(evidence["configuration_sha256"]) == set(
        EXPECTED_SCENARIO_IDS
    )


def test_reproduction_commands_include_integrated_suite(generated):
    if generated is None:
        pytest.skip("P5 evidence has not been generated")
    evidence, _, _ = generated
    reproduction = evidence["reproduction"]
    integrated = reproduction["integrated_test_command"]
    assert "test_p4.py" in integrated
    assert "test_p5.py" in integrated
    assert "tests" in integrated
    assert evidence["raw_trials_path"].endswith(
        "results/raw/P5_trials.jsonl"
    )


def test_no_secret_values_in_p5_evidence(generated):
    if generated is None:
        pytest.skip("P5 evidence has not been generated")
    evidence, records, raw_text = generated
    aggregate_text = EVIDENCE_PATH.read_text(encoding="utf-8")

    forbidden = (
        '"private_key":',
        '"secret_key":',
        '"confirmation_tag":',
        '"kem_ciphertext":',
        '"seed":',
        '"shared_secret":',
        '"client_finished_tag":',
        '"server_finished_tag":',
    )
    for token in forbidden:
        assert token not in raw_text
        assert token not in aggregate_text

    for record in records:
        for side in ("protected", "naive"):
            value = record[side][
                "attacker_shared_secret_match_boolean"
            ]
            assert value is None or isinstance(value, bool)
            decapsulation = record[side][
                "attacker_decapsulation_success"
            ]
            assert decapsulation is None or isinstance(
                decapsulation, bool
            )


def test_p3_and_p4_evidence_are_preserved():
    p3 = json.loads(
        (EXPERIMENT_DIR / "P3_evidence.json").read_text(
            encoding="utf-8"
        )
    )
    p4 = json.loads(
        (EXPERIMENT_DIR / "P4_evidence.json").read_text(
            encoding="utf-8"
        )
    )
    assert p3["summary"]["all_passed"] is True
    assert p3["summary"]["total"] == 15
    assert p4["summary"] == {
        "all_passed": True,
        "passed": 23,
        "failed": 0,
        "total": 23,
    }


def test_reference_protocol_is_unchanged_and_isolated():
    import qpriv_zta.handshake as reference_handshake

    reference_source = inspect.getsource(reference_handshake)
    assert "naive_control" not in reference_source

    p5_source = inspect.getsource(p5_harness)
    assert "import socket" not in p5_source
    assert "import ssl" not in p5_source
    assert "asyncio" not in p5_source
    assert "naive_control" in p5_source
