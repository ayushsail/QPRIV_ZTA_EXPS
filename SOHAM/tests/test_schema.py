"""Tests for E6 CSV schemas and append-only behaviour."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from qpriv_zta.experiments.e6_schema import (
    BENCHMARK_FIELDS,
    append_csv,
    as_bool,
)


def _row(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {name: "" for name in BENCHMARK_FIELDS}
    row.update(
        {
            "run_id": "E6-test",
            "experiment_id": "E6",
            "phase": "measured",
            "reportable": True,
            "success": True,
            "parameter_set": "ML-DSA-44",
            "operation": "sign",
            "iteration": 0,
            "duration_ns": 1000,
            "duration_ms": 0.001,
        }
    )
    row.update(overrides)
    return row


def test_append_csv_creates_header_once(tmp_path: Path) -> None:
    path = tmp_path / "results.csv"
    assert append_csv(path, BENCHMARK_FIELDS, [_row(iteration=0)]) == 1
    assert append_csv(path, BENCHMARK_FIELDS, [_row(iteration=1)]) == 1
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 2
    assert rows[0]["iteration"] == "0"
    assert rows[1]["iteration"] == "1"
    assert rows[0]["reportable"] == "True"


def test_append_csv_refuses_schema_mismatch(tmp_path: Path) -> None:
    path = tmp_path / "results.csv"
    append_csv(path, BENCHMARK_FIELDS, [_row()])
    with pytest.raises(ValueError):
        append_csv(path, BENCHMARK_FIELDS[:-1], [_row()])


def test_append_csv_requires_all_fields(tmp_path: Path) -> None:
    path = tmp_path / "results.csv"
    with pytest.raises(ValueError):
        append_csv(path, BENCHMARK_FIELDS, [{"run_id": "missing-everything-else"}])


def test_append_csv_noop_for_no_rows(tmp_path: Path) -> None:
    path = tmp_path / "results.csv"
    assert append_csv(path, BENCHMARK_FIELDS, []) == 0
    assert not path.exists()


@pytest.mark.parametrize(
    "value, expected",
    [(True, True), ("True", True), ("true", True), ("1", True), (False, False), ("False", False), ("", False), (None, False), ("nan", False)],
)
def test_as_bool(value: object, expected: bool) -> None:
    assert as_bool(value) is expected
