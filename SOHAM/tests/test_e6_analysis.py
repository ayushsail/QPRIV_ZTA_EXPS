"""Tests for E6 summary statistics and report generation."""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from qpriv_zta.experiments import e6_analysis
from qpriv_zta.experiments.e6_analysis import (
    analyze_run,
    compute_all_run_summary,
    compute_batch_summary,
    compute_latency_summary,
    compute_size_summary,
    compute_verification_summary,
    load_run,
)
from qpriv_zta.experiments.e6_schema import (
    BENCHMARK_FIELDS,
    DESCRIPTOR_FIELDS,
    VERIFICATION_FIELDS,
)

EXPECTED_SIZES = {
    "ML-DSA-44": {"public_key": 1312, "secret_key": 2560, "signature": 2420},
    "ML-DSA-65": {"public_key": 1952, "secret_key": 4032, "signature": 3309},
    "ML-DSA-87": {"public_key": 2592, "secret_key": 4896, "signature": 4627},
}


def _latency_frame() -> pd.DataFrame:
    rows = []
    for index, value in enumerate(range(1, 11)):
        rows.append(
            {
                "parameter_set": "ML-DSA-44",
                "operation": "sign",
                "phase": "measured",
                "reportable": True,
                "success": True,
                "duration_ms": float(value),
            }
        )
    rows.append(
        {
            "parameter_set": "ML-DSA-44",
            "operation": "sign",
            "phase": "measured",
            "reportable": True,
            "success": False,
            "duration_ms": 999.0,
        }
    )
    rows.append(
        {
            "parameter_set": "ML-DSA-44",
            "operation": "sign",
            "phase": "warmup",
            "reportable": False,
            "success": True,
            "duration_ms": 500.0,
        }
    )
    rows.append(
        {
            "parameter_set": "ML-DSA-65",
            "operation": "verify",
            "phase": "measured",
            "reportable": True,
            "success": True,
            "duration_ms": 0.5,
        }
    )
    return pd.DataFrame(rows)


def test_latency_summary_statistics_are_exact() -> None:
    summary = compute_latency_summary(_latency_frame())
    row = summary[(summary["parameter_set"] == "ML-DSA-44") & (summary["operation"] == "sign")].iloc[0]
    assert row["n_total"] == 11
    assert row["n_success"] == 10
    assert row["n_failure"] == 1
    assert row["success_rate"] == pytest.approx(10 / 11)
    assert row["median_ms"] == pytest.approx(5.5)
    assert row["p95_ms"] == pytest.approx(np.percentile(np.arange(1.0, 11.0), 95, method="linear"))
    assert row["min_ms"] == pytest.approx(1.0)
    assert row["max_ms"] == pytest.approx(10.0)
    assert row["mean_ms"] == pytest.approx(5.5)
    assert row["std_ms"] == pytest.approx(np.std(np.arange(1.0, 11.0), ddof=1))


def test_latency_summary_excludes_warmup_and_unreportable_rows() -> None:
    summary = compute_latency_summary(_latency_frame())
    sign_row = summary[(summary["parameter_set"] == "ML-DSA-44") & (summary["operation"] == "sign")].iloc[0]
    assert sign_row["max_ms"] < 500.0
    assert len(summary) == 2


def test_latency_summary_handles_all_failures() -> None:
    frame = pd.DataFrame(
        [
            {
                "parameter_set": "ML-DSA-87",
                "operation": "keygen",
                "phase": "measured",
                "reportable": True,
                "success": False,
                "duration_ms": 1.0,
            }
        ]
    )
    summary = compute_latency_summary(frame)
    row = summary.iloc[0]
    assert row["n_total"] == 1
    assert row["n_success"] == 0
    assert math.isnan(row["median_ms"])


def test_all_run_summary_keeps_runs_separate() -> None:
    first = _latency_frame()
    first["run_id"] = "E6-run-1"
    second = _latency_frame()
    second["run_id"] = "E6-run-2"
    second["duration_ms"] = second["duration_ms"] * 2.0
    summary = compute_all_run_summary(pd.concat([first, second], ignore_index=True))
    assert set(summary["run_id"]) == {"E6-run-1", "E6-run-2"}
    sign_44 = summary[
        (summary["parameter_set"] == "ML-DSA-44") & (summary["operation"] == "sign")
    ]
    assert len(sign_44) == 2
    medians = sign_44.set_index("run_id")["median_ms"]
    assert medians["E6-run-1"] == pytest.approx(5.5)
    assert medians["E6-run-2"] == pytest.approx(11.0)
    assert sign_44["n_total"].eq(11).all()


def test_batch_summary_counts_each_batch() -> None:
    frame = _latency_frame()
    frame["batch"] = 0
    frame.loc[frame.index[:5], "batch"] = 1
    summary = compute_batch_summary(frame)
    sign_rows = summary[(summary["parameter_set"] == "ML-DSA-44") & (summary["operation"] == "sign")]
    assert set(sign_rows["batch"].astype(int)) == {0, 1}
    assert sign_rows["n_total"].sum() == 11


def test_verification_summary_counts_outcomes() -> None:
    frame = pd.DataFrame(
        [
            {
                "parameter_set": "ML-DSA-44",
                "case_id": "P01_valid",
                "case_description": "Valid descriptor and valid signature",
                "expected_accept": True,
                "observed_accept": True,
                "passed": True,
                "error_type": "",
                "duration_ms": 1.0,
            },
            {
                "parameter_set": "ML-DSA-44",
                "case_id": "P01_valid",
                "case_description": "Valid descriptor and valid signature",
                "expected_accept": True,
                "observed_accept": True,
                "passed": True,
                "error_type": "",
                "duration_ms": 2.0,
            },
            {
                "parameter_set": "ML-DSA-44",
                "case_id": "N14_signature_bitflip",
                "case_description": "One random bit flipped in a valid signature",
                "expected_accept": False,
                "observed_accept": False,
                "passed": True,
                "error_type": "",
                "duration_ms": 3.0,
            },
        ]
    )
    summary = compute_verification_summary(frame)
    positive = summary[summary["case_id"] == "P01_valid"].iloc[0]
    negative = summary[summary["case_id"] == "N14_signature_bitflip"].iloc[0]
    assert positive["trials"] == 2
    assert positive["accepted_count"] == 2
    assert positive["passed_count"] == 2
    assert positive["all_passed"]
    assert negative["trials"] == 1
    assert negative["rejected_count"] == 1
    assert negative["all_passed"]


def test_size_summary_matches_expected_sizes() -> None:
    rows = []
    for parameter_set, expected in EXPECTED_SIZES.items():
        rows.append(
            {
                "parameter_set": parameter_set,
                "phase": "measured",
                "operation": "keygen",
                "success": True,
                "public_key_bytes": expected["public_key"],
                "secret_key_bytes": expected["secret_key"],
                "signature_bytes": "",
                "message_bytes": 500,
            }
        )
        rows.append(
            {
                "parameter_set": parameter_set,
                "phase": "measured",
                "operation": "sign",
                "success": True,
                "public_key_bytes": expected["public_key"],
                "secret_key_bytes": expected["secret_key"],
                "signature_bytes": expected["signature"],
                "message_bytes": 500,
            }
        )
    frame = pd.DataFrame(rows)
    descriptors = pd.DataFrame(
        [{"parameter_set": name, "descriptor_bytes": 500} for name in EXPECTED_SIZES]
    )
    summary = compute_size_summary(frame, descriptors, EXPECTED_SIZES)
    assert len(summary) == 3
    assert summary["match_public_key"].all()
    assert summary["match_secret_key"].all()
    assert summary["match_signature"].all()
    assert (summary["message_bytes"] == 500).all()


def _write_synthetic_inputs(tmp_path: Path) -> dict[str, Path]:
    run_id = "E6-test-run"
    raw_rows = []
    for parameter_set, expected in EXPECTED_SIZES.items():
        for operation in ("keygen", "sign", "verify"):
            for iteration in range(4):
                row = {name: "" for name in BENCHMARK_FIELDS}
                row.update(
                    {
                        "run_id": run_id,
                        "timestamp_utc": "2026-12-04T12:00:00Z",
                        "experiment_id": "E6",
                        "phase": "measured",
                        "reportable": True,
                        "backend": "liboqs-python",
                        "python_binding_version": "0.16.0.2",
                        "native_liboqs_version": "0.16.0",
                        "parameter_set": parameter_set,
                        "nist_level": {"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}[parameter_set],
                        "operation": operation,
                        "batch": iteration // 2,
                        "iteration": iteration,
                        "duration_ns": 1_000_000 * (iteration + 1),
                        "duration_ms": float(iteration + 1),
                        "success": True,
                        "message_kind": "protocol_descriptor",
                        "message_bytes": 500,
                        "public_key_bytes": expected["public_key"],
                        "secret_key_bytes": expected["secret_key"],
                        "signature_bytes": expected["signature"] if operation != "keygen" else "",
                        "timer": "time.perf_counter_ns",
                        "gc_disabled": True,
                        "os": "Test OS",
                        "cpu": "Test CPU",
                    }
                )
                raw_rows.append(row)
    raw_path = tmp_path / "raw" / "E6_mldsa.csv"
    raw_path.parent.mkdir(parents=True)
    pd.DataFrame(raw_rows, columns=BENCHMARK_FIELDS).to_csv(raw_path, index=False)

    verification_rows = []
    for parameter_set in EXPECTED_SIZES:
        for case_id, expected_accept in (
            ("P01_valid", True),
            ("N14_signature_bitflip", False),
        ):
            for trial in range(2):
                row = {name: "" for name in VERIFICATION_FIELDS}
                row.update(
                    {
                        "run_id": run_id,
                        "timestamp_utc": "2026-12-04T12:00:00Z",
                        "experiment_id": "E6",
                        "parameter_set": parameter_set,
                        "case_id": case_id,
                        "case_description": case_id,
                        "expected_accept": expected_accept,
                        "observed_accept": expected_accept,
                        "passed": True,
                        "trial": trial,
                        "duration_ms": 1.0,
                    }
                )
                verification_rows.append(row)
    verification_path = tmp_path / "raw" / "E6_verification_tests.csv"
    pd.DataFrame(verification_rows, columns=VERIFICATION_FIELDS).to_csv(
        verification_path, index=False
    )

    descriptors = []
    for parameter_set in EXPECTED_SIZES:
        row = {name: "" for name in DESCRIPTOR_FIELDS}
        row.update(
            {
                "run_id": run_id,
                "timestamp_utc": "2026-12-04T12:00:00Z",
                "experiment_id": "E6",
                "parameter_set": parameter_set,
                "protocol": "QPriv-ZTA",
                "protocol_version": "1.0",
                "descriptor_type": "PQC-AUTH-DESCRIPTOR",
                "server_identity": "zta-pdp://qpriv.example",
                "kem_algorithm": "ML-KEM-768",
                "key_id": f"key-{parameter_set}",
                "signature_algorithm": parameter_set,
                "descriptor_sha256": "ab" * 32,
                "descriptor_bytes": 500,
                "public_key_bytes": EXPECTED_SIZES[parameter_set]["public_key"],
                "signature_bytes": EXPECTED_SIZES[parameter_set]["signature"],
                "initial_verification": True,
            }
        )
        descriptors.append(row)
    descriptors_path = tmp_path / "raw" / "E6_descriptors.csv"
    pd.DataFrame(descriptors, columns=DESCRIPTOR_FIELDS).to_csv(descriptors_path, index=False)

    manifest = {
        "schema_version": "1.0",
        "experiment_id": "E6",
        "run_id": run_id,
        "status": "COMPLETED",
        "started_at_utc": "2026-12-04T12:00:00Z",
        "finished_at_utc": "2026-12-04T12:10:00Z",
        "iterations": 4,
        "warmup_iterations": 2,
        "batch_size": 2,
        "timer": "time.perf_counter_ns",
        "config_sha256": "cd" * 32,
        "config_snapshot": {
            "signature": {"expected_sizes": EXPECTED_SIZES},
            "experiment": {"iterations": 4},
        },
        "environment": {
            "os": "Test OS",
            "cpu": "Test CPU",
            "cpu_physical_cores": 4,
            "cpu_logical_cores": 8,
            "ram_total_gb": 8.0,
            "python_version": "3.13.0",
            "python_executable": "python.exe",
            "tools": {"cmake": "cmake version 4.0", "ninja": "1.11", "git": "git version 2.0"},
            "git_commit": "0" * 40,
            "python_packages": {"liboqs-python": "0.16.0.2"},
            "liboqs_build": {
                "commit": "1" * 40,
                "describe": "0.16.0",
                "build_type": "Release",
                "shared_library": "ON",
                "openssl": "OFF",
                "minimal_build": "ML-KEM;ML-DSA",
                "compiler": {"path": "cl.exe", "version": "19.29"},
            },
        },
        "backend": {
            "native_liboqs_version": "0.16.0",
            "python_binding_version": "0.16.0.2",
            "install_prefix": "vendor/liboqs-install",
            "shared_library": "vendor/liboqs-install/bin/oqs.dll",
            "shared_library_sha256": "ef" * 32,
        },
        "availability": [
            {
                "parameter_set": parameter_set,
                "status": "AVAILABLE",
                "claimed_nist_level": {"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}[parameter_set],
                "actual_public_key_bytes": expected["public_key"],
                "expected_public_key_bytes": expected["public_key"],
                "actual_secret_key_bytes": expected["secret_key"],
                "expected_secret_key_bytes": expected["secret_key"],
                "actual_signature_bytes": expected["signature"],
                "expected_signature_bytes": expected["signature"],
                "sizes_match": True,
                "reason": "",
            }
            for parameter_set, expected in EXPECTED_SIZES.items()
        ],
        "descriptors": {},
        "verification": {"security_check_passed": True},
    }
    manifest_path = tmp_path / "raw" / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {
        "raw": raw_path,
        "verification": verification_path,
        "descriptors": descriptors_path,
        "manifest": manifest_path,
    }


def test_analyze_run_writes_processed_outputs_figures_and_report(tmp_path: Path) -> None:
    inputs = _write_synthetic_inputs(tmp_path)
    processed_dir = tmp_path / "processed"
    figures_dir = tmp_path / "figures"
    report_path = tmp_path / "E6_REPORT.md"
    result = analyze_run(
        repo_root=tmp_path,
        raw_path=inputs["raw"],
        verification_path=inputs["verification"],
        descriptors_path=inputs["descriptors"],
        manifest_path=inputs["manifest"],
        processed_dir=processed_dir,
        figures_dir=figures_dir,
        report_path=report_path,
        run_id="E6-test-run",
    )
    assert result["measured_rows"] == 36
    assert result["verification_rows"] == 12
    for key in (
        "summary_csv",
        "all_runs_csv",
        "batch_csv",
        "sizes_csv",
        "verification_summary_csv",
        "availability_csv",
    ):
        assert result[key].exists(), key
    for path in result["figures"].values():
        assert path.exists() and path.stat().st_size > 0

    summary = pd.read_csv(result["summary_csv"])
    sign_65 = summary[(summary["parameter_set"] == "ML-DSA-65") & (summary["operation"] == "sign")].iloc[0]
    assert sign_65["median_ms"] == pytest.approx(2.5)
    assert sign_65["n_total"] == 4

    text = report_path.read_text(encoding="utf-8")
    assert "# E6 — ML-DSA Benchmark Report" in text
    assert "`E6-test-run`" in text
    assert "**COMPLETED**" in text
    assert "2.5000 ms" in text
    assert "ML-DSA-87 2.5000 ms" in text
    assert "All recorded positive and negative verification trials matched their expected outcome" in text
    assert "For every executed parameter set" in text
    assert "figures/E6_latency_median.png" in text
    assert "### Repeatability across retained runs" in text
    assert "retains **1** complete run(s)" in text


def test_load_run_selects_latest_and_numeric_types(tmp_path: Path) -> None:
    inputs = _write_synthetic_inputs(tmp_path)
    run_id, frame = load_run(inputs["raw"])
    assert run_id == "E6-test-run"
    assert frame["duration_ms"].dtype.kind == "f"
    assert frame["success"].all()
    with pytest.raises(ValueError):
        load_run(inputs["raw"], "missing-run")
