"""End-to-end smoke test for the E6 harness using the real local liboqs build."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from qpriv_zta.experiments.e6 import DEFAULT_CONFIG, load_config, make_run_id, run_e6
from qpriv_zta.experiments.e6_schema import BENCHMARK_FIELDS, VERIFICATION_FIELDS

ITERATIONS = 4
WARMUP = 1
NEGATIVE_TRIALS = 2


@pytest.fixture(scope="module")
def smoke_run(tmp_path_factory: pytest.TempPathFactory) -> dict:
    repo_root = tmp_path_factory.mktemp("e6-smoke")
    result = run_e6(
        DEFAULT_CONFIG,
        iterations=ITERATIONS,
        warmup_iterations=WARMUP,
        batch_size=2,
        negative_trials=NEGATIVE_TRIALS,
        repo_root=repo_root,
    )
    return {"repo_root": repo_root, "result": result}


def test_smoke_run_completes(smoke_run: dict) -> None:
    result = smoke_run["result"]
    assert result["status"] == "COMPLETED"
    assert result["parameter_sets_executed"] == ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    assert result["iterations"] == ITERATIONS
    assert result["warmup_iterations"] == WARMUP
    assert result["negative_trials"] == NEGATIVE_TRIALS


def test_smoke_run_raw_rows(smoke_run: dict) -> None:
    root = smoke_run["repo_root"]
    raw_path = root / "results" / "raw" / "E6_mldsa.csv"
    with raw_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == BENCHMARK_FIELDS
        rows = list(reader)
    assert len(rows) == 3 * 3 * ITERATIONS
    assert {row["operation"] for row in rows} == {"keygen", "sign", "verify"}
    assert all(row["phase"] == "measured" for row in rows)
    assert all(row["success"] == "True" for row in rows)
    assert all(row["gc_disabled"] == "True" for row in rows)
    assert all(row["timer"] == "time.perf_counter_ns" for row in rows)
    assert "private_key" not in reader.fieldnames
    assert "secret_key" not in reader.fieldnames

    warmup_path = root / "results" / "raw" / "E6_warmup.csv"
    with warmup_path.open(newline="", encoding="utf-8") as handle:
        warmup_rows = list(csv.DictReader(handle))
    assert len(warmup_rows) == 3 * 3 * WARMUP
    assert all(row["phase"] == "warmup" for row in warmup_rows)
    assert all(row["reportable"] == "False" for row in warmup_rows)


def test_smoke_run_descriptors(smoke_run: dict) -> None:
    root = smoke_run["repo_root"]
    path = root / "results" / "raw" / "E6_descriptors.csv"
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 3
    by_parameter = {row["parameter_set"]: row for row in rows}
    for parameter_set, expected_signature in (
        ("ML-DSA-44", "2420"),
        ("ML-DSA-65", "3309"),
        ("ML-DSA-87", "4627"),
    ):
        assert by_parameter[parameter_set]["signature_bytes"] == expected_signature
        assert by_parameter[parameter_set]["signature_algorithm"] == parameter_set
        assert by_parameter[parameter_set]["initial_verification"] == "True"
        assert by_parameter[parameter_set]["descriptor_sha256"]
        assert by_parameter[parameter_set]["kem_public_key_sha256"]


def test_smoke_run_verification_matrix(smoke_run: dict) -> None:
    root = smoke_run["repo_root"]
    path = root / "results" / "raw" / "E6_verification_tests.csv"
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == VERIFICATION_FIELDS
        rows = list(reader)
    expected_cases = 1 + 12 + 8
    assert len(rows) == 3 * expected_cases * NEGATIVE_TRIALS
    assert all(row["passed"] == "True" for row in rows)
    assert any(row["expected_accept"] == "True" and row["observed_accept"] == "True" for row in rows)
    assert any(row["expected_accept"] == "False" and row["observed_accept"] == "False" for row in rows)
    assert any(row["case_id"] == "N17_unrelated_key" for row in rows)


def test_smoke_run_analysis_outputs(smoke_run: dict) -> None:
    root = smoke_run["repo_root"]
    analysis = smoke_run["result"]["analysis"]
    for key in (
        "summary_csv",
        "all_runs_csv",
        "batch_csv",
        "sizes_csv",
        "verification_summary_csv",
        "availability_csv",
    ):
        assert Path(analysis[key]).exists(), key
    for path in analysis["figures"].values():
        assert Path(path).exists() and Path(path).stat().st_size > 0
    report_path = Path(analysis["report"])
    text = report_path.read_text(encoding="utf-8")
    assert "# E6 — ML-DSA Benchmark Report" in text
    assert "**COMPLETED**" in text
    assert "ML-DSA-44" in text and "ML-DSA-65" in text and "ML-DSA-87" in text
    assert "For every executed parameter set" in text
    assert "All recorded positive and negative verification trials" in text
    assert "2420" in text and "3309" in text and "4627" in text


def test_manifest_records_provenance(smoke_run: dict) -> None:
    root = smoke_run["repo_root"]
    manifest_path = Path(smoke_run["result"]["manifest_path"])
    assert manifest_path.exists()
    import json

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["experiment_id"] == "E6"
    assert manifest["status"] == "COMPLETED"
    assert manifest["iterations"] == ITERATIONS
    assert manifest["backend"]["native_liboqs_version"] == "0.16.0"
    assert manifest["backend"]["shared_library_sha256"]
    assert manifest["environment"]["cpu"]
    assert manifest["verification"]["security_check_passed"] is True
    assert manifest["verification"]["failed_trials"] == 0
    assert manifest["benchmark_failure_count"] == 0
    assert manifest["parameter_sets_requested"] == ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    # The smoke run writes its artefacts only under the temporary repository root.
    assert (root / "results" / "raw" / "E6_run_manifest.json").exists()


def test_smoke_run_outputs_are_confined_to_temp_repository(smoke_run: dict) -> None:
    root = Path(smoke_run["repo_root"]).resolve()
    result = smoke_run["result"]
    paths = [Path(result["manifest_path"]), Path(result["latest_manifest_path"])]
    paths.extend(
        Path(result["analysis"][key])
        for key in (
            "summary_csv",
            "all_runs_csv",
            "batch_csv",
            "sizes_csv",
            "verification_summary_csv",
            "availability_csv",
            "report",
        )
    )
    paths.extend(Path(path) for path in result["analysis"]["figures"].values())
    for path in paths:
        assert path.resolve().is_relative_to(root), path


def test_make_run_id_is_sortable_and_unique() -> None:
    first = make_run_id()
    second = make_run_id()
    assert first.startswith("E6-")
    assert first != second
    assert len(first.split("-")) == 3


def test_load_config_rejects_unknown_parameter_set(tmp_path: Path) -> None:
    config = load_config()
    config["signature"]["parameter_sets"] = ["ML-DSA-44", "Falcon-512"]
    path = tmp_path / "bad.yaml"
    import yaml

    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(path)


def test_load_config_rejects_batch_larger_than_iterations(tmp_path: Path) -> None:
    config = load_config()
    config["experiment"]["batch_size"] = config["experiment"]["iterations"] + 1
    path = tmp_path / "bad.yaml"
    import yaml

    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(path)


def test_load_config_rejects_unknown_timer(tmp_path: Path) -> None:
    config = load_config()
    config["experiment"]["timer"] = "time.time_ns"
    path = tmp_path / "bad.yaml"
    import yaml

    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(path)
