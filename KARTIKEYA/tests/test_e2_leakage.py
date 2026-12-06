"""Leakage, selection-discipline and export-safety tests for E2."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from src.experiments.run_e2 import (
    check_raw_columns,
    load_e2_config,
    select_configuration,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def e2_config() -> dict:
    config, _base = load_e2_config(PROJECT_ROOT / "configs" / "config_e2.yaml")
    return config


def test_frozen_split_is_reused(e2_config: dict) -> None:
    assert list(e2_config["split"]["enrolment_sessions"]) == [1, 2, 3]
    assert list(e2_config["split"]["validation_sessions"]) == [4]
    assert list(e2_config["split"]["test_sessions"]) == [5, 6, 7, 8]


def test_primary_quantizer_is_frozen_e1_rule(e2_config: dict) -> None:
    specs = {item["name"]: item for item in e2_config["quantizer"]["specs"]}
    primary = specs[e2_config["quantizer"]["primary"]]
    assert primary["bit_rule"] == "ge"
    assert int(primary["majority_tie"]) == 1
    assert ">=" in e2_config["quantization"]["bit_rule"]
    assert int(e2_config["quantization"]["n_bits"]) == 31


def test_bch_sweep_is_fixed_to_n31(e2_config: dict) -> None:
    assert int(e2_config["bch"]["n"]) == 31
    assert [int(item["k"]) for item in e2_config["bch"]["configs"]] == [
        26, 21, 16, 11, 6, 1
    ]


def _validation_frame(config: dict) -> pd.DataFrame:
    rows = []
    for name, k, genuine, impostor in (
        ("BCH_31_26_t1", 26, 0.10, 0.00),
        ("BCH_31_16_t3", 16, 0.40, 0.02),
        ("BCH_31_1_t15", 1, 0.50, 0.50),
    ):
        rows.append(
            {
                "run_id": "TEST",
                "split": "validation",
                "quantizer": config["quantizer"]["primary"],
                "bch_config": name,
                "user_id_pseudonym": "U001",
                "n": 31,
                "k": k,
                "d": 3,
                "t": 1,
                "genuine_success_rate": genuine,
                "impostor_rate": impostor,
                "youden_j": genuine - impostor,
                "genuine_success_median": genuine,
                "impostor_rate_median": impostor,
                "hamming_genuine_mean": 15.0,
                "hamming_impostor_mean": 15.5,
                "decoder_failure_rate_genuine": 0.0,
                "decoder_failure_rate_impostor": 0.0,
                "miscorrection_rate_genuine": 0.0,
                "miscorrection_rate_impostor": 0.0,
            }
        )
    return pd.DataFrame(rows)


def test_no_configuration_selected_from_test(e2_config: dict) -> None:
    selection = select_configuration(_validation_frame(e2_config), e2_config)
    assert selection["rule"]["test_used_for_selection"] is False
    assert selection["rule"]["fit_split"] == "validation (session 4)"
    assert selection["defensible"] is False
    # Fallback order: highest genuine success (0.50 for the [31,1] code).
    assert selection["selected_bch"] == "BCH_31_1_t15"


def test_defensible_configuration_uses_thresholds(e2_config: dict) -> None:
    frame = _validation_frame(e2_config)
    frame.loc[frame["bch_config"] == "BCH_31_16_t3", "genuine_success_rate"] = 0.9
    frame.loc[frame["bch_config"] == "BCH_31_16_t3", "impostor_rate"] = 0.005
    frame.loc[frame["bch_config"] == "BCH_31_16_t3", "youden_j"] = 0.895
    selection = select_configuration(frame, e2_config)
    assert selection["selected_bch"] == "BCH_31_16_t3"
    assert selection["defensible"] is True


def test_raw_export_guard_flags_secret_columns(tmp_path: Path) -> None:
    safe = tmp_path / "safe.csv"
    pd.DataFrame(
        {"user_id_pseudonym": ["U001"], "hamming_distance": [7]}
    ).to_csv(safe, index=False)
    assert check_raw_columns(safe)["passed"] is True

    unsafe = tmp_path / "unsafe.csv"
    pd.DataFrame(
        {"user_id_pseudonym": ["U001"], "codeword": ["0101"]}
    ).to_csv(unsafe, index=False)
    result = check_raw_columns(unsafe)
    assert result["passed"] is False
    assert "codeword" in result["forbidden_columns"]


def test_selection_json_contains_no_codewords(e2_config: dict, tmp_path: Path) -> None:
    selection = select_configuration(_validation_frame(e2_config), e2_config)
    target = tmp_path / "selection.json"
    target.write_text(json.dumps(selection), encoding="utf-8")
    text = target.read_text(encoding="utf-8").lower()
    for token in ("codeword", "parity_bits", "secret"):
        assert token not in text
