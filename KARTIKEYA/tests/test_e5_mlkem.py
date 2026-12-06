"""E5 ML-KEM benchmark tests.

These tests validate mechanism availability, correctness, size reporting,
CSV structure, summary calculation, and secret non-leakage properties for the
E5 ML-KEM benchmark module.
"""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from src.experiments import run_e5


EXPECTED_MECHANISMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SECRET_COLUMN_NAMES = {
    "secret_key",
    "shared_secret",
    "private_key",
    "ss_sender",
    "ss_receiver",
    "plaintext_secret",
}


def test_expected_mlkem_mechanisms_available():
    enabled = run_e5.oqs.get_enabled_kem_mechanisms()
    for name in EXPECTED_MECHANISMS:
        assert name in enabled, f"Expected mechanism not enabled: {name}"


@pytest.mark.parametrize("name", EXPECTED_MECHANISMS)
def test_keygen_encap_decap_and_shared_secret_agreement(name):
    with run_e5.KeyEncapsulation(name) as kem:
        public_key = kem.generate_keypair()
        assert isinstance(public_key, (bytes, bytearray))
        assert len(public_key) == kem.details["length_public_key"]

        ciphertext, ss_sender = kem.encap_secret(public_key)
        assert len(ciphertext) == kem.details["length_ciphertext"]
        assert len(ss_sender) == kem.details["length_shared_secret"]

        ss_receiver = kem.decap_secret(ciphertext)
        assert len(ss_receiver) == kem.details["length_shared_secret"]
        assert ss_sender == ss_receiver


@pytest.mark.parametrize("name", EXPECTED_MECHANISMS)
def test_correctness_test_reports_agreement(name):
    successes = 0
    n_trials = 5
    for _ in range(n_trials):
        with run_e5.KeyEncapsulation(name) as kem:
            pk = kem.generate_keypair()
            ct, ss1 = kem.encap_secret(pk)
            ss2 = kem.decap_secret(ct)
            if ss1 == ss2:
                successes += 1
    assert successes == n_trials


@pytest.mark.parametrize("name", EXPECTED_MECHANISMS)
def test_cryptographic_sizes_match_implementation(name):
    sizes = run_e5.measure_sizes(name)
    with run_e5.KeyEncapsulation(name) as kem:
        d = kem.details
        assert sizes["public_key_size_bytes"] == d["length_public_key"]
        assert sizes["secret_key_size_bytes"] == d["length_secret_key"]
        assert sizes["ciphertext_size_bytes"] == d["length_ciphertext"]
        assert sizes["shared_secret_size_bytes"] == d["length_shared_secret"]
    assert all(v > 0 for v in sizes.values())


def test_unsupported_algorithm_handled():
    ok, err = run_e5.mechanism_available("ML-KEM-9999-DOES-NOT-EXIST")
    assert ok is False
    assert isinstance(err, str) and err

    ok2, err2 = run_e5.mechanism_available("NOT-A-KEM")
    assert ok2 is False
    assert isinstance(err2, str) and err2


def test_summary_statistics_calculation():
    rows = []
    for i in range(1, 6):
        rows.append({
            "parameter_set": "ML-KEM-512",
            "operation": "keygen",
            "duration_ms": float(i),  # 1..5
            "success": True,
        })
    rows.append({
        "parameter_set": "ML-KEM-512",
        "operation": "keygen",
        "duration_ms": 100.0,
        "success": False,
    })
    throughput_meta = {
        "ML-KEM-512": {"throughput": {"keygen": {"operations": 2000, "elapsed_s": 2.0, "ops_per_sec": 1000.0}}}
    }
    summary = run_e5.summarize_rows(rows, throughput_meta)
    assert len(summary) == 1
    s = summary[0]
    assert s["parameter_set"] == "ML-KEM-512"
    assert s["operation"] == "keygen"
    assert s["n_operations"] == 6
    assert s["min_latency_ms"] == 1.0
    assert s["max_latency_ms"] == 100.0
    assert s["median_latency_ms"] == pytest.approx(3.5)
    assert s["mean_latency_ms"] == pytest.approx((1 + 2 + 3 + 4 + 5 + 100) / 6)
    assert s["success_count"] == 5
    assert s["failure_count"] == 1
    assert s["failure_rate"] == pytest.approx(1 / 6)
    assert s["throughput_ops_per_sec"] == 1000.0


def test_csv_output_structure_and_no_secret_material(tmp_path: Path):
    name = "ML-KEM-512"
    sizes = run_e5.measure_sizes(name)
    run_id = "E5_test_run"
    hw = "test-hw"
    rows, meta = _tiny_benchmark(name, run_id=run_id, sizes=sizes, hw_label=hw)
    assert len(rows) > 0

    for row in rows:
        for col in run_e5.RAW_FIELDNAMES:
            assert col in row

    lowered = {c.lower() for c in run_e5.RAW_FIELDNAMES}
    # No columns that could contain actual secret material (values). Size metadata columns are allowed.
    forbidden_exact = {"secret_key", "private_key", "shared_secret", "ss_sender", "ss_receiver", "shared_secret_value", "secret_key_bytes"}
    assert lowered.isdisjoint(forbidden_exact)
    for c in run_e5.RAW_FIELDNAMES:
        lc = c.lower()
        # allow *_size_bytes metadata, but forbid raw secret-bearing columns
        if lc.endswith("_size_bytes") or lc.endswith("_size"):
            continue
        assert "secret_key" not in lc
        assert "private_key" not in lc
        assert "shared_secret" not in lc
        assert "ss_sender" not in lc
        assert "ss_receiver" not in lc

    for row in rows:
        for k, v in row.items():
            assert not isinstance(v, (bytes, bytearray))
            if k.endswith("_size_bytes"):
                assert isinstance(v, int)

    out = tmp_path / "e5.csv"
    run_e5.write_csv(out, run_e5.RAW_FIELDNAMES, rows)
    with out.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        cols = reader.fieldnames or []
        assert cols == run_e5.RAW_FIELDNAMES
        disk_rows = list(reader)
    assert len(disk_rows) == len(rows)
    for r in disk_rows:
        assert r["parameter_set"] == name
        assert r["operation"] in {"keygen", "encaps", "decaps"}
        int(r["duration_ns"])
        float(r["duration_ms"])

    summary = run_e5.summarize_rows(rows, {name: meta})
    assert len(summary) == 3
    ops = {s["operation"] for s in summary}
    assert ops == {"keygen", "encaps", "decaps"}
    for s in summary:
        assert s["n_operations"] > 0
        assert s["success_count"] + s["failure_count"] == s["n_operations"]
        assert 0 <= s["failure_rate"] <= 1


def _tiny_benchmark(name: str, *, run_id: str, sizes: dict, hw_label: str):
    """Run a minimal benchmark (1 batch, few iterations) for test speed."""
    old_batches = run_e5.BATCH_COUNT
    old_iters = run_e5.ITERATIONS_PER_BATCH
    old_warm = run_e5.WARMUP_COUNT
    old_tp = run_e5.THROUGHPUT_OPS
    run_e5.BATCH_COUNT = 1
    run_e5.ITERATIONS_PER_BATCH = 5
    run_e5.WARMUP_COUNT = 2
    run_e5.THROUGHPUT_OPS = 10
    try:
        rows, meta = run_e5.benchmark_parameter_set(
            name,
            run_id=run_id,
            sizes=sizes,
            hw_label=hw_label,
            liboqs_version="test",
            python_version="test",
        )
        return rows, meta
    finally:
        run_e5.BATCH_COUNT = old_batches
        run_e5.ITERATIONS_PER_BATCH = old_iters
        run_e5.WARMUP_COUNT = old_warm
        run_e5.THROUGHPUT_OPS = old_tp
