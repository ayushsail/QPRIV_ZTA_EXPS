"""Tests for E7 CSV loading and negative-test classification."""

from __future__ import annotations

import csv
from pathlib import Path

import pandas as pd

from qpriv_zta.experiments.e7_analysis import (
    _negative_rows,
    compute_summary,
    load_run,
)
from qpriv_zta.experiments.e7_schema import BENCHMARK_FIELDS


def _row(**overrides):
    row = {field: "" for field in BENCHMARK_FIELDS}
    row.update(
        {
            "run_id": "E7-test",
            "experiment_id": "E7",
            "phase": "negative",
            "operation": "witness_reject",
            "iteration": 0,
            "duration_ms": 1.0,
            "valid": False,
            "failure_stage": "witness_generation",
            "case_id": "invalid_outside_radius",
        }
    )
    row.update(overrides)
    return row


def test_load_run_filters_and_coerces(tmp_path: Path) -> None:
    path = tmp_path / "E7_zkp.csv"
    rows = [
        _row(run_id="E7-a", phase="witness", operation="witness_generate", valid=True, failure_stage="", duration_ms="2.5"),
        _row(run_id="E7-b", phase="witness", operation="witness_generate", valid=True, failure_stage="", duration_ms="7.5"),
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=BENCHMARK_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    run_id, frame = load_run(path, "E7-a")
    assert run_id == "E7-a"
    assert len(frame) == 1
    assert frame.iloc[0]["duration_ms"] == 2.5
    assert bool(frame.iloc[0]["valid"]) is True


def test_compute_summary_groups_by_case() -> None:
    frame = pd.DataFrame(
        [
            _row(phase="prove", operation="proof_generate", valid=True, duration_ms=10.0, proof_bytes=800),
            _row(phase="prove", operation="proof_generate", valid=True, duration_ms=20.0, proof_bytes=800),
        ]
    )
    frame["valid"] = frame["valid"].astype(bool)
    frame["duration_ms"] = frame["duration_ms"].astype(float)
    summary = compute_summary(frame)
    assert len(summary) == 1
    assert summary.iloc[0]["n"] == 2
    assert summary.iloc[0]["median_ms"] == 15.0
    assert summary.iloc[0]["proof_bytes"] == 800


def test_negative_rows_distinguish_rejection_from_acceptance() -> None:
    frame = pd.DataFrame(
        [
            _row(operation="witness_reject", valid=False, failure_stage="witness_generation"),
            _row(operation="verify_tampered_public", valid=False, failure_stage=""),
            _row(operation="verify_tampered_public", valid=True, failure_stage="SECURITY_FAILURE"),
            _row(operation="verify_control", valid=True, failure_stage=""),
            _row(operation="verify_control", valid=False, failure_stage="verification"),
        ]
    )
    records = _negative_rows(frame)
    assert [record["passed"] for record in records] == [True, True, False, True, False]
