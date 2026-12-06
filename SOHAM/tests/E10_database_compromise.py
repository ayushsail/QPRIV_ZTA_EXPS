"""Tests for Experiment E10: database compromise evaluation.

These tests use synthetic test accounts and test secrets only. No real user
credentials, raw biometric records, production databases, device secrets or
private keys appear in the test outputs. The full 2^18 offline brute-force is
not executed in tests; instead the verification oracle is confirmed with a
single Poseidon hash, which is sufficient to demonstrate the mechanism.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from qpriv_zta.behaviour.fuzzy import BCH_63_18_21, enroll
from qpriv_zta.crypto.commitment import commitment
from qpriv_zta.crypto.poseidon import pack_bits
from qpriv_zta.experiments.e10 import (
    DEFAULT_CONFIG,
    ScenarioSpec,
    _message_bits,
    build_server_record,
    create_registration,
    load_config,
    run_scenario,
)
from qpriv_zta.experiments.e10_analysis import compute_summary, load_rows, write_summary
from qpriv_zta.paths import REPO_ROOT

CONFIG = load_config(DEFAULT_CONFIG)
MASTER_SEED = int(CONFIG["experiment"]["master_seed"])
TEMPLATE_BITS = BCH_63_18_21.encode(_message_bits(MASTER_SEED % (1 << 18)))


def _enrollment(account_index: int) -> object:
    target_id = f"synthetic-account-{account_index + 1:02d}"
    return enroll(
        target_id=target_id,
        template_bits=tuple(TEMPLATE_BITS),
        master_seed=MASTER_SEED,
        seed_purpose=f"e10-test|{target_id}",
    )


def test_enrollment_creates_public_and_private_parts() -> None:
    enrollment = _enrollment(0)
    # Public values are well-formed field elements.
    assert enrollment.commitment > 0
    assert enrollment.helper_hash > 0
    # Private values are present in the client enrolment object but are not
    # part of the server record.
    assert 0 < enrollment.secret_hi < (1 << 128)
    assert 0 < enrollment.secret_lo < (1 << 128)
    assert len(enrollment.helper_data) == BCH_63_18_21.n
    assert len(enrollment.codeword) == BCH_63_18_21.n
    # The stored commitment binds the codeword to the device secret.
    assert commitment(enrollment.codeword, enrollment.secret_hi, enrollment.secret_lo) == enrollment.commitment


def test_server_record_excludes_private_material() -> None:
    enrollment = _enrollment(0)
    record = build_server_record(
        enrollment=enrollment,
        account_index=0,
        population_mean=[100.0] * 63,
        config=CONFIG,
    )
    exposed = record.exposed_fields()
    forbidden = ("secret_hi", "secret_lo", "helper_data", "codeword", "device_secret")
    for field_name in exposed:
        for token in forbidden:
            assert token not in field_name.lower(), f"exposed field leaks {token}: {field_name}"
    # The commitment and helper hash are public.
    assert str(enrollment.commitment) in record.to_dict().values()
    assert str(enrollment.helper_hash) in record.to_dict().values()


def test_database_only_has_no_verification_oracle() -> None:
    enrollment = _enrollment(0)
    record = build_server_record(
        enrollment=enrollment,
        account_index=0,
        population_mean=[100.0] * 63,
        config=CONFIG,
    )
    scenario = ScenarioSpec(
        scenario_id="database_only",
        name="Database only",
        has_device_secret=False,
        has_public_artifacts=False,
        description="server record only",
    )
    result = run_scenario(
        scenario=scenario,
        enrollment=enrollment,
        server_record=record,
        codeword_space_budget=int(CONFIG["experiment"]["codeword_space_size"]),
        run_full_bruteforce=False,
    )
    assert result.commitment_verification_oracle is False
    assert result.commitment_verification_success is False
    assert result.codeword_recovered is False
    assert "no device secret" in result.limitation.lower()
    assert "oracle" in result.limitation.lower()


def test_database_plus_public_artifacts_behaves_like_database_only() -> None:
    enrollment = _enrollment(0)
    record = build_server_record(
        enrollment=enrollment,
        account_index=0,
        population_mean=[100.0] * 63,
        config=CONFIG,
    )
    scenario = ScenarioSpec(
        scenario_id="database_plus_public_artifacts",
        name="Database + public protocol artifacts",
        has_device_secret=False,
        has_public_artifacts=True,
        description="server record plus public artifacts",
    )
    result = run_scenario(
        scenario=scenario,
        enrollment=enrollment,
        server_record=record,
        codeword_space_budget=int(CONFIG["experiment"]["codeword_space_size"]),
        run_full_bruteforce=False,
    )
    assert result.commitment_verification_oracle is False
    assert result.commitment_verification_success is False
    assert result.codeword_recovered is False
    assert result.impersonation_success is False


def test_device_secret_enables_commitment_verification() -> None:
    enrollment = _enrollment(0)
    record = build_server_record(
        enrollment=enrollment,
        account_index=0,
        population_mean=[100.0] * 63,
        config=CONFIG,
    )
    scenario = ScenarioSpec(
        scenario_id="database_plus_device_secret",
        name="Database + device secret",
        has_device_secret=True,
        has_public_artifacts=False,
        description="server record plus device secret",
    )
    result = run_scenario(
        scenario=scenario,
        enrollment=enrollment,
        server_record=record,
        codeword_space_budget=int(CONFIG["experiment"]["codeword_space_size"]),
        run_full_bruteforce=False,
    )
    # The verification oracle exists and the enrolled codeword verifies against C.
    assert result.commitment_verification_oracle is True
    assert result.commitment_verification_success is True
    # Direct oracle check: Poseidon(c || s) == C.
    assert commitment(enrollment.codeword, enrollment.secret_hi, enrollment.secret_lo) == enrollment.commitment


def test_device_secret_alone_is_insufficient_for_impersonation() -> None:
    enrollment = _enrollment(0)
    record = build_server_record(
        enrollment=enrollment,
        account_index=0,
        population_mean=[100.0] * 63,
        config=CONFIG,
    )
    scenario = ScenarioSpec(
        scenario_id="database_plus_device_secret",
        name="Database + device secret",
        has_device_secret=True,
        has_public_artifacts=False,
        description="server record plus device secret",
    )
    result = run_scenario(
        scenario=scenario,
        enrollment=enrollment,
        server_record=record,
        codeword_space_budget=int(CONFIG["experiment"]["codeword_space_size"]),
        run_full_bruteforce=False,
    )
    # Helper data P is client-side only; helper_hash is one-way. Impersonation
    # is not possible from a database compromise even with the device secret.
    assert result.impersonation_tested is False
    assert result.impersonation_success is False
    assert "helper_data" in result.limitation.lower()


def test_public_verification_data_is_not_secret() -> None:
    enrollment = _enrollment(0)
    record = build_server_record(
        enrollment=enrollment,
        account_index=0,
        population_mean=[100.0] * 63,
        config=CONFIG,
    )
    public_keys = record.public_keys
    zkp = record.zkp_artifacts
    # These fields exist and are labelled as public / not secret.
    assert "ml_dsa_public_key_sha256" in public_keys
    assert "kem_metadata" in public_keys
    assert "verification_key_sha256" in zkp
    assert "public_circuit" in zkp
    text = json_text(record)
    assert "not a secret" in text


def json_text(record: object) -> str:
    import json

    return json.dumps(record.to_dict(), sort_keys=True)


def test_compute_summary_aggregates_by_scenario() -> None:
    csv_path = REPO_ROOT / "results" / "raw" / "E10_database_compromise.csv"
    if not csv_path.exists():
        pytest.skip("raw E10 CSV not produced yet")
    frame = load_rows(csv_path)
    assert not frame.empty
    summary = compute_summary(frame)
    assert len(summary) >= 1
    for row in summary:
        assert "scenario" in row
        assert "accounts" in row
        assert "commitment_verification_success_rate" in row


def test_write_summary_and_report_from_rows(tmp_path: Path) -> None:
    csv_path = REPO_ROOT / "results" / "raw" / "E10_database_compromise.csv"
    if not csv_path.exists():
        pytest.skip("raw E10 CSV not produced yet")
    frame = load_rows(csv_path)
    summary_path = tmp_path / "E10_summary_test.csv"
    summary = write_summary(frame, summary_path, config=CONFIG)
    assert summary_path.is_file()
    assert not summary.empty
    assert list(summary.columns) == [
        "run_id",
        "scenario",
        "scenario_name",
        "accounts",
        "accounts_with_oracle",
        "accounts_codeword_recovered",
        "accounts_commitment_verified",
        "accounts_template_recovered",
        "accounts_impersonation_success",
        "guessing_budget",
        "total_guesses_tested",
        "commitment_verification_success_rate",
        "template_recovery_success_rate",
        "impersonation_success_rate",
        "key_limitation",
    ]


def test_no_private_material_in_raw_csv() -> None:
    csv_path = REPO_ROOT / "results" / "raw" / "E10_database_compromise.csv"
    if not csv_path.exists():
        pytest.skip("raw E10 CSV not produced yet")
    text = csv_path.read_text(encoding="utf-8").lower()

    # Recreate the deterministic enrolment so we can check that the *actual*
    # private values never appear in the CSV. Descriptive mentions of
    # "helper_data" / "device_secret" in limitation text are expected and fine;
    # what must not appear are the secret values themselves.
    enrollment = _enrollment(0)
    secret_values = (str(enrollment.secret_hi), str(enrollment.secret_lo))
    for value in secret_values:
        assert value not in text, f"device secret limb leaked into CSV: {value}"

    # The enrolled helper data and codeword arrays must not be published.
    helper_text = ",".join(str(bit) for bit in enrollment.helper_data)
    codeword_text = ",".join(str(bit) for bit in enrollment.codeword)
    assert helper_text not in text, "helper data array leaked into CSV"
    assert codeword_text not in text, "codeword array leaked into CSV"

    # No row may expose secret_hi/secret_lo/helper_data/codeword as a data
    # field (only as descriptive text). Check the available_fields column.
    import csv as _csv

    with csv_path.open(newline="", encoding="utf-8") as handle:
        for row in _csv.DictReader(handle):
            available = row.get("available_fields", "")
            for token in ("secret_hi", "secret_lo", "helper_data", "codeword"):
                assert token not in available.lower(), (
                    f"secret field exposed as data: {token} in {available}"
                )
