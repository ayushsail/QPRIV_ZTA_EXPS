"""Execute QPriv-ZTA Experiment E5: ML-KEM Benchmark.

Run from the project root::

    python -m src.experiments.run_e5

Benchmarks ML-KEM-512, ML-KEM-768, and ML-KEM-1024 key establishment
operations using the Open Quantum Safe (liboqs / liboqs-python) binding.

This script:
- checks mechanism availability
- runs correctness tests (shared-secret agreement) before benchmarking
- benchmarks key generation, encapsulation, and decapsulation separately
- records per-iteration raw measurements and processed summaries
- generates figures and an environment/report record

No secret-key or shared-secret values are written to logs or CSV files.
"""

from __future__ import annotations

import csv
import json
import platform
import statistics
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import psutil

import oqs
from oqs import KeyEncapsulation

# --------------------------------------------------------------------------- #
# Paths / constants
# --------------------------------------------------------------------------- #
PROJECT_ROOT = Path(__file__).resolve().parents[2]
RESULTS_RAW = PROJECT_ROOT / "results" / "raw"
RESULTS_PROCESSED = PROJECT_ROOT / "results" / "processed"
FIGURES_DIR = PROJECT_ROOT / "figures"
LOGS_DIR = PROJECT_ROOT / "logs"
REPORTS_DIR = PROJECT_ROOT / "reports"

for d in [RESULTS_RAW, RESULTS_PROCESSED, FIGURES_DIR, LOGS_DIR, REPORTS_DIR]:
    d.mkdir(parents=True, exist_ok=True)

MECHANISM_NAMES = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
WARMUP_COUNT = 50
BATCH_COUNT = 3
ITERATIONS_PER_BATCH = 1000  # measured iterations per batch per operation
THROUGHPUT_OPS = 2000  # fixed-count throughput probe per operation

RAW_FIELDNAMES = [
    "run_id",
    "timestamp",
    "parameter_set",
    "operation",
    "batch_id",
    "iteration",
    "duration_ns",
    "duration_ms",
    "public_key_size_bytes",
    "secret_key_size_bytes",
    "ciphertext_size_bytes",
    "shared_secret_size_bytes",
    "success",
    "cpu_usage_percent",
    "memory_rss_mb",
    "library_version",
    "python_version",
    "hardware",
    "seed_or_run_identifier",
    "notes",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_id_now() -> str:
    return datetime.now(timezone.utc).strftime("E5_%Y%m%dT%H%M%SZ")


def detect_hardware() -> dict[str, str]:
    return {
        "os": f"{platform.system()} {platform.release()}",
        "os_version": platform.version(),
        "machine": platform.machine(),
        "cpu_model": platform.processor() or platform.machine() or "unknown",
        "logical_cores": str(psutil.cpu_count(logical=True)),
        "physical_cores": str(psutil.cpu_count(logical=False)),
        "ram_gib": f"{psutil.virtual_memory().total / (1024 ** 3):.2f}",
    }


def get_python_version() -> str:
    return platform.python_version()


def get_liboqs_info() -> dict[str, Any]:
    info: dict[str, Any] = {
        "liboqs_version": oqs.oqs_version(),
        "oqs_python_version": oqs.oqs_python_version(),
        "enabled_kem_mechanisms": oqs.get_enabled_kem_mechanisms(),
        "supported_kem_mechanisms_count": len(oqs.get_supported_kem_mechanisms()),
    }
    try:
        import importlib.metadata as md
        info["oqs_python_package_version"] = md.version("liboqs-python")
    except Exception:
        info["oqs_python_package_version"] = info["oqs_python_version"]
    return info


def git_commit_hash() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=PROJECT_ROOT, text=True, stderr=subprocess.DEVNULL
        ).strip()
        return out
    except Exception:
        return "unknown"


def cpu_power_profile_note() -> str:
    if platform.system() != "Windows":
        return "unavailable (non-Windows)"
    try:
        out = subprocess.check_output(["powercfg", "/GETACTIVESCHEME"], text=True, stderr=subprocess.DEVNULL)
        return out.strip()
    except Exception:
        return "unavailable"


def sample_resource_usage(proc: psutil.Process) -> dict[str, float]:
    # cpu_percent(interval=None) is non-blocking process-level sample (primed before loops).
    try:
        cpu = proc.cpu_percent(interval=None)
        mem_mb = proc.memory_info().rss / (1024 * 1024)
    except Exception:
        cpu = 0.0
        mem_mb = 0.0
    return {"cpu_usage_percent": float(cpu), "memory_rss_mb": float(mem_mb)}


def mechanism_available(name: str) -> tuple[bool, str | None]:
    try:
        with KeyEncapsulation(name) as kem:
            _ = kem.details
        return True, None
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


def measure_sizes(name: str) -> dict[str, int]:
    with KeyEncapsulation(name) as kem:
        d = kem.details
        # Use implementation-reported lengths (not hardcoded).
        return {
            "public_key_size_bytes": int(d["length_public_key"]),
            "secret_key_size_bytes": int(d["length_secret_key"]),
            "ciphertext_size_bytes": int(d["length_ciphertext"]),
            "shared_secret_size_bytes": int(d["length_shared_secret"]),
        }


# --------------------------------------------------------------------------- #
# Correctness
# --------------------------------------------------------------------------- #

def run_correctness_tests(n_trials: int = 20) -> dict[str, dict[str, Any]]:
    """Run correctness round-trip tests for all mechanisms.

    No secret or shared-secret values are recorded.
    """
    results: dict[str, dict[str, Any]] = {}
    for name in MECHANISM_NAMES:
        available, err = mechanism_available(name)
        if not available:
            results[name] = {
                "parameter_set": name,
                "n_trials": 0,
                "successful_trials": 0,
                "failed_trials": 0,
                "shared_secret_agreement": False,
                "error_messages": err or "mechanism unavailable",
            }
            continue

        successes = 0
        failures = 0
        errors: list[str] = []
        for i in range(n_trials):
            try:
                with KeyEncapsulation(name) as kem:
                    public_key = kem.generate_keypair()
                    ciphertext, ss_sender = kem.encap_secret(public_key)
                    ss_receiver = kem.decap_secret(ciphertext)
                    if ss_sender == ss_receiver:
                        successes += 1
                    else:
                        failures += 1
                        errors.append(f"trial {i}: shared secret mismatch")
            except Exception as e:
                failures += 1
                errors.append(f"trial {i}: {type(e).__name__}: {e}")

        results[name] = {
            "parameter_set": name,
            "n_trials": n_trials,
            "successful_trials": successes,
            "failed_trials": failures,
            "shared_secret_agreement": (failures == 0 and successes == n_trials),
            "error_messages": "; ".join(errors) if errors else "",
        }
    return results


# --------------------------------------------------------------------------- #
# Benchmarking
# --------------------------------------------------------------------------- #

def _make_row(
    *,
    run_id: str,
    timestamp: str,
    parameter_set: str,
    operation: str,
    batch_id: str,
    iteration: int,
    duration_ns: int,
    success: bool,
    sizes: dict[str, int],
    cpu_usage_percent: float,
    memory_rss_mb: float,
    liboqs_version: str,
    python_version: str,
    hardware: str,
    seed_or_run_identifier: str,
    notes: str,
) -> dict[str, Any]:
    return {
        "run_id": run_id,
        "timestamp": timestamp,
        "parameter_set": parameter_set,
        "operation": operation,
        "batch_id": batch_id,
        "iteration": iteration,
        "duration_ns": int(duration_ns),
        "duration_ms": duration_ns / 1_000_000,
        "public_key_size_bytes": sizes["public_key_size_bytes"],
        "secret_key_size_bytes": sizes["secret_key_size_bytes"],
        "ciphertext_size_bytes": sizes["ciphertext_size_bytes"],
        "shared_secret_size_bytes": sizes["shared_secret_size_bytes"],
        "success": bool(success),
        "cpu_usage_percent": cpu_usage_percent,
        "memory_rss_mb": memory_rss_mb,
        "library_version": liboqs_version,
        "python_version": python_version,
        "hardware": hardware,
        "seed_or_run_identifier": seed_or_run_identifier,
        "notes": notes,
    }


def benchmark_parameter_set(
    name: str,
    *,
    run_id: str,
    sizes: dict[str, int],
    hw_label: str,
    liboqs_version: str,
    python_version: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Benchmark one parameter set. Returns (raw_rows, meta)."""
    proc = psutil.Process()
    proc.cpu_percent(interval=None)  # prime
    rows: list[dict[str, Any]] = []
    meta: dict[str, Any] = {
        "parameter_set": name,
        "batches": BATCH_COUNT,
        "iterations_per_batch": ITERATIONS_PER_BATCH,
        "warmup_per_operation_per_batch": WARMUP_COUNT,
    }

    for batch in range(1, BATCH_COUNT + 1):
        batch_id = f"batch_{batch}"

        # --- Key generation ---
        with KeyEncapsulation(name) as kem:
            # warmup (excluded)
            for _ in range(WARMUP_COUNT):
                kem.generate_keypair()
            for i in range(1, ITERATIONS_PER_BATCH + 1):
                t0 = time.perf_counter_ns()
                try:
                    _pk = kem.generate_keypair()
                    ok = True
                except Exception:
                    ok = False
                t1 = time.perf_counter_ns()
                usage = sample_resource_usage(proc)
                rows.append(_make_row(
                    run_id=run_id, timestamp=utc_now(), parameter_set=name, operation="keygen",
                    batch_id=batch_id, iteration=i, duration_ns=t1 - t0, success=ok,
                    sizes=sizes, **usage, liboqs_version=liboqs_version, python_version=python_version,
                    hardware=hw_label, seed_or_run_identifier=run_id, notes="measured",
                ))

        # --- Encapsulation (measure only encap_secret) ---
        with KeyEncapsulation(name) as kem:
            public_key = kem.generate_keypair()
            for _ in range(WARMUP_COUNT):
                _ct, _ss = kem.encap_secret(public_key)
            for i in range(1, ITERATIONS_PER_BATCH + 1):
                t0 = time.perf_counter_ns()
                try:
                    _ct, _ss = kem.encap_secret(public_key)
                    ok = True
                except Exception:
                    ok = False
                t1 = time.perf_counter_ns()
                usage = sample_resource_usage(proc)
                rows.append(_make_row(
                    run_id=run_id, timestamp=utc_now(), parameter_set=name, operation="encaps",
                    batch_id=batch_id, iteration=i, duration_ns=t1 - t0, success=ok,
                    sizes=sizes, **usage, liboqs_version=liboqs_version, python_version=python_version,
                    hardware=hw_label, seed_or_run_identifier=run_id, notes="measured",
                ))

        # --- Decapsulation (measure only decap_secret) ---
        with KeyEncapsulation(name) as kem:
            public_key = kem.generate_keypair()
            # Precompute ciphertext pool outside timed region
            pool: list[bytes] = []
            for _ in range(100):
                ct, _ss = kem.encap_secret(public_key)
                pool.append(ct)
            for j in range(WARMUP_COUNT):
                _ss = kem.decap_secret(pool[j % len(pool)])
            for i in range(1, ITERATIONS_PER_BATCH + 1):
                ct = pool[(i - 1) % len(pool)]
                t0 = time.perf_counter_ns()
                try:
                    _ss = kem.decap_secret(ct)
                    ok = True
                except Exception:
                    ok = False
                t1 = time.perf_counter_ns()
                usage = sample_resource_usage(proc)
                rows.append(_make_row(
                    run_id=run_id, timestamp=utc_now(), parameter_set=name, operation="decaps",
                    batch_id=batch_id, iteration=i, duration_ns=t1 - t0, success=ok,
                    sizes=sizes, **usage, liboqs_version=liboqs_version, python_version=python_version,
                    hardware=hw_label, seed_or_run_identifier=run_id, notes="measured",
                ))

    # --- Throughput probe (separate, fixed-count) ---
    throughput: dict[str, Any] = {}
    for op_name in ["keygen", "encaps", "decaps"]:
        with KeyEncapsulation(name) as kem:
            public_key = kem.generate_keypair()
            pool: list[bytes] = []
            if op_name == "decaps":
                for _ in range(100):
                    ct, _ss = kem.encap_secret(public_key)
                    pool.append(ct)
            # warmup small
            for j in range(20):
                if op_name == "keygen":
                    kem.generate_keypair()
                elif op_name == "encaps":
                    kem.encap_secret(public_key)
                else:
                    kem.decap_secret(pool[j % len(pool)])
            # timed batch
            n = THROUGHPUT_OPS
            if op_name == "keygen":
                t0 = time.perf_counter_ns()
                for _ in range(n):
                    kem.generate_keypair()
                t1 = time.perf_counter_ns()
            elif op_name == "encaps":
                t0 = time.perf_counter_ns()
                for _ in range(n):
                    kem.encap_secret(public_key)
                t1 = time.perf_counter_ns()
            else:
                t0 = time.perf_counter_ns()
                for i in range(n):
                    kem.decap_secret(pool[i % len(pool)])
                t1 = time.perf_counter_ns()
            elapsed_s = (t1 - t0) / 1_000_000_000
            throughput[op_name] = {
                "operations": n,
                "elapsed_s": elapsed_s,
                "ops_per_sec": (n / elapsed_s) if elapsed_s > 0 else None,
            }
    meta["throughput"] = throughput
    meta["throughput_method"] = (
        f"Fixed-count throughput probe: {THROUGHPUT_OPS} operations per operation type, "
        "timed as a single batch after 20 warmup operations. Decapsulation used a "
        "precomputed pool of 100 ciphertexts (ciphertext generation excluded from timed region)."
    )
    return rows, meta

# --------------------------------------------------------------------------- #
# Summary / output
# --------------------------------------------------------------------------- #

def summarize_rows(rows: list[dict[str, Any]], throughput_meta: dict[str, Any]) -> list[dict[str, Any]]:
    summary: list[dict[str, Any]] = []
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in rows:
        groups.setdefault((r["parameter_set"], r["operation"]), []).append(r)
    for (ps, op), items in sorted(groups.items()):
        durations = [float(it["duration_ms"]) for it in items]
        successes = sum(1 for it in items if it["success"])
        failures = sum(1 for it in items if not it["success"])
        tp = throughput_meta.get(ps, {}).get("throughput", {}).get(op, {})
        summary.append({
            "parameter_set": ps,
            "operation": op,
            "n_operations": len(items),
            "median_latency_ms": float(statistics.median(durations)),
            "p95_latency_ms": float(np.percentile(durations, 95)),
            "min_latency_ms": float(min(durations)),
            "max_latency_ms": float(max(durations)),
            "std_dev_latency_ms": float(statistics.pstdev(durations)),
            "mean_latency_ms": float(statistics.mean(durations)),
            "success_count": successes,
            "failure_count": failures,
            "failure_rate": (failures / len(items)) if items else 0.0,
            "throughput_ops_per_sec": tp.get("ops_per_sec"),
            "throughput_ops_count": tp.get("operations"),
            "throughput_elapsed_s": tp.get("elapsed_s"),
        })
    return summary


def write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)


def save_latency_figures(summary: list[dict[str, Any]]) -> list[Path]:
    paths: list[Path] = []
    param_sets = [p for p in MECHANISM_NAMES if any(s["parameter_set"] == p for s in summary)]

    def get_stat(ps: str, op: str, key: str) -> float:
        for s in summary:
            if s["parameter_set"] == ps and s["operation"] == op:
                return float(s[key])
        return 0.0

    for op, fname, title in [
        ("keygen", "E5_kg_latency_comparison.png", "ML-KEM Key Generation Latency"),
        ("encaps", "E5_enc_latency_comparison.png", "ML-KEM Encapsulation Latency"),
        ("decaps", "E5_decap_latency_comparison.png", "ML-KEM Decapsulation Latency"),
    ]:
        med = [get_stat(ps, op, "median_latency_ms") for ps in param_sets]
        p95 = [get_stat(ps, op, "p95_latency_ms") for ps in param_sets]
        x = np.arange(len(param_sets))
        width = 0.35
        fig, ax = plt.subplots(figsize=(8, 4.5))
        ax.bar(x - width/2, med, width, label="Median")
        ax.bar(x + width/2, p95, width, label="P95")
        ax.set_xticks(x)
        ax.set_xticklabels(param_sets)
        ax.set_ylabel("Latency (ms)")
        ax.set_title(title)
        ax.legend()
        ax.grid(axis="y", alpha=0.3)
        fig.tight_layout()
        p = FIGURES_DIR / fname
        fig.savefig(p, dpi=150)
        plt.close(fig)
        paths.append(p)
    return paths


def save_distribution_figure(rows: list[dict[str, Any]]) -> Path:
    param_sets = [p for p in MECHANISM_NAMES if any(r["parameter_set"] == p for r in rows)]
    ops = ["keygen", "encaps", "decaps"]
    op_labels = {"keygen": "KeyGen", "encaps": "Encaps", "decaps": "Decaps"}
    fig, axes = plt.subplots(1, 3, figsize=(13, 4.5), sharey=False)
    for ax, op in zip(axes, ops):
        data = []
        labels = []
        for ps in param_sets:
            vals = [r["duration_ms"] for r in rows if r["parameter_set"] == ps and r["operation"] == op and r["success"]]
            if vals:
                data.append(vals)
                labels.append(ps.replace("ML-KEM-", ""))
        if data:
            ax.boxplot(data, tick_labels=labels, showfliers=False)
        ax.set_title(op_labels[op])
        ax.set_xlabel("Parameter set")
        ax.set_ylabel("Latency (ms)")
        ax.grid(axis="y", alpha=0.3)
    fig.suptitle("ML-KEM Latency Distributions (outliers hidden)")
    fig.tight_layout()
    p = FIGURES_DIR / "E5_latency_distribution_comparison.png"
    fig.savefig(p, dpi=150)
    plt.close(fig)
    return p


def save_size_figure(sizes_by_ps: dict[str, dict[str, int]]) -> Path:
    param_sets = [p for p in MECHANISM_NAMES if p in sizes_by_ps]
    categories = ["public_key_size_bytes", "secret_key_size_bytes", "ciphertext_size_bytes", "shared_secret_size_bytes"]
    cat_labels = ["Public key", "Secret key", "Ciphertext", "Shared secret"]
    x = np.arange(len(cat_labels))
    width = 0.25
    fig, ax = plt.subplots(figsize=(9, 4.8))
    for i, ps in enumerate(param_sets):
        vals = [sizes_by_ps[ps].get(c, 0) for c in categories]
        ax.bar(x + (i - (len(param_sets)-1)/2) * width, vals, width, label=ps)
    ax.set_xticks(x)
    ax.set_xticklabels(cat_labels)
    ax.set_ylabel("Size (bytes)")
    ax.set_title("ML-KEM Cryptographic Size Comparison")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    p = FIGURES_DIR / "E5_size_comparison.png"
    fig.savefig(p, dpi=150)
    plt.close(fig)
    return p


def write_report(
    *,
    report_path: Path,
    run_id: str,
    env: dict[str, Any],
    correctness: dict[str, dict[str, Any]],
    summary: list[dict[str, Any]],
    sizes_by_ps: dict[str, dict[str, int]],
    throughput_meta: dict[str, Any],
    figure_paths: list[Path],
) -> None:
    lines: list[str] = []
    lines.append("# QPriv-ZTA Experiment E5: ML-KEM Benchmark Report")
    lines.append("")
    lines.append(f"- Run ID: `{run_id}`")
    lines.append(f"- Date (UTC): {utc_now()}")
    lines.append(f"- Git commit: `{env.get('git_commit', 'unknown')}`")
    lines.append("")
    lines.append("## 1. Experiment Aim and Objectives")
    lines.append("")
    lines.append("Measure the computational and communication cost of the ML-KEM key-establishment operations used by QPriv-ZTA, using the Open Quantum Safe `liboqs` C library via the `liboqs-python` binding. The benchmark covers ML-KEM-512, ML-KEM-768, and ML-KEM-1024 and reports key generation, encapsulation, and decapsulation latency, cryptographic artifact sizes, success/failure rates, and process-level resource observations.")
    lines.append("")
    lines.append("## 2. Hardware and Software Environment")
    lines.append("")
    hw = env.get("hardware", {})
    lines.append(f"- OS: {hw.get('os', 'N/A')} ({hw.get('os_version', '')})")
    lines.append(f"- Machine: {hw.get('machine', 'N/A')}")
    lines.append(f"- CPU: {hw.get('cpu_model', 'N/A')}")
    lines.append(f"- Logical cores: {hw.get('logical_cores', 'N/A')} (physical: {hw.get('physical_cores', 'N/A')})")
    lines.append(f"- RAM: {hw.get('ram_gib', 'N/A')} GiB")
    lines.append(f"- Python: {env.get('python_version', 'N/A')}")
    lines.append(f"- liboqs version: {env.get('liboqs_version', 'N/A')}")
    lines.append(f"- liboqs-python version: {env.get('oqs_python_version', 'N/A')} (package: {env.get('oqs_python_package_version', 'N/A')})")
    lines.append(f"- CPU power/perf profile: {env.get('cpu_power_profile', 'N/A')}")
    lines.append(f"- Git commit: `{env.get('git_commit', 'N/A')}`")
    lines.append("")
    lines.append("## 3. ML-KEM Parameter Sets Tested")
    lines.append("")
    for name in MECHANISM_NAMES:
        avail = name in sizes_by_ps
        lines.append(f"- {name}: {'available and benchmarked' if avail else 'NOT available (see notes)'}")
    lines.append("")
    lines.append("## 4. Implementation and Library Versions")
    lines.append("")
    lines.append("- Binding: `oqs.KeyEncapsulation` from `liboqs-python` (Open Quantum Safe).")
    lines.append("- Enabled KEM mechanisms (from implementation): " + ", ".join(env.get("enabled_kem_mechanisms", [])))
    lines.append("- Timing API: `time.perf_counter_ns()` (monotonic, high-resolution). Durations converted to milliseconds for reporting.")
    lines.append("- The benchmark measures key generation, encapsulation, and decapsulation as separate operations (no CSV/console/file I/O inside timed regions).")
    lines.append("")
    lines.append("## 5. Correctness-Test Methodology and Results")
    lines.append("")
    lines.append("Before benchmarking each parameter set, a round-trip correctness test was run: generate key pair, encapsulate to public key, decapsulate ciphertext with secret key, and assert sender/receiver shared secrets match exactly. No secret-key or shared-secret values were logged; only agreement status and lengths were recorded.")
    lines.append("")
    lines.append("| Parameter set | Trials | Successful | Failed | Shared-secret agreement |")
    lines.append("|---|---:|---:|---:|---|")
    for name in MECHANISM_NAMES:
        c = correctness.get(name, {})
        lines.append(f"| {name} | {c.get('n_trials',0)} | {c.get('successful_trials',0)} | {c.get('failed_trials',0)} | {c.get('shared_secret_agreement', False)} |")
    lines.append("")
    lines.append("## 6. Benchmark Methodology")
    lines.append("")
    lines.append(f"- Warm-up: {WARMUP_COUNT} untimed operations per operation type per batch (excluded from results).")
    lines.append(f"- Measured iterations: {BATCH_COUNT} batches x {ITERATIONS_PER_BATCH} iterations = {BATCH_COUNT*ITERATIONS_PER_BATCH} measured iterations per operation per parameter set.")
    lines.append("- Key generation: timed `generate_keypair()` only (fresh generation per iteration).")
    lines.append("- Encapsulation: timed `encap_secret(public_key)` only, using a public key generated before the measured loop.")
    lines.append("- Decapsulation: timed `decap_secret(ciphertext)` only, using a precomputed pool of 100 ciphertexts generated outside the timed region; ciphertext generation is excluded from decapsulation timing.")
    lines.append("- Resource sampling: process-level CPU% (`psutil.cpu_percent`) and RSS memory (MB) sampled per iteration (non-blocking). This is process-level, not per-operation isolated micro-measurement.")
    lines.append("- Throughput: separate fixed-count probe (" + str(THROUGHPUT_OPS) + " ops) timed as a single batch after 20 warmup operations; reported as ops/sec. Throughput is not inferred from the single fastest iteration.")
    lines.append("")
    lines.append("## 7. Warm-up and Iteration Counts")
    lines.append("")
    lines.append(f"- Warm-up count (per op/batch): {WARMUP_COUNT}")
    lines.append(f"- Batches: {BATCH_COUNT}")
    lines.append(f"- Iterations per batch: {ITERATIONS_PER_BATCH}")
    lines.append(f"- Total measured per op/parameter set: {BATCH_COUNT*ITERATIONS_PER_BATCH}")
    lines.append("")

    def table_for_op(op: str, title: str) -> None:
        lines.append(f"## {title}")
        lines.append("")
        lines.append("| Parameter set | N | Median (ms) | P95 (ms) | Min (ms) | Max (ms) | Mean (ms) | Std dev (ms) | Success | Fail | Fail rate | Throughput (ops/s) |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for s in [x for x in summary if x["operation"] == op]:
            tp = s.get("throughput_ops_per_sec")
            tp_s = f"{tp:.2f}" if isinstance(tp, (int, float)) else "N/A"
            lines.append(f"| {s['parameter_set']} | {s['n_operations']} | {s['median_latency_ms']:.6f} | {s['p95_latency_ms']:.6f} | {s['min_latency_ms']:.6f} | {s['max_latency_ms']:.6f} | {s['mean_latency_ms']:.6f} | {s['std_dev_latency_ms']:.6f} | {s['success_count']} | {s['failure_count']} | {s['failure_rate']:.6f} | {tp_s} |")
        lines.append("")

    table_for_op("keygen", "8. Key Generation Results")
    table_for_op("encaps", "9. Encapsulation Results")
    table_for_op("decaps", "10. Decapsulation Results")

    lines.append("## 11. Cryptographic Size Comparison")
    lines.append("")
    lines.append("Sizes below are reported by the liboqs implementation (`kem.details`) for the measured parameter set.")
    lines.append("")
    lines.append("| Parameter set | Public key (B) | Secret key (B) | Ciphertext (B) | Shared secret (B) |")
    lines.append("|---|---:|---:|---:|---:|")
    for ps in MECHANISM_NAMES:
        sz = sizes_by_ps.get(ps)
        if not sz:
            lines.append(f"| {ps} | N/A | N/A | N/A | N/A |")
        else:
            lines.append(f"| {ps} | {sz['public_key_size_bytes']} | {sz['secret_key_size_bytes']} | {sz['ciphertext_size_bytes']} | {sz['shared_secret_size_bytes']} |")
    lines.append("")

    lines.append("## 12. CPU and Memory Observations")
    lines.append("")
    lines.append("Resource usage was sampled at process level (RSS MB, CPU percent). These samples indicate the benchmark process footprint during the run, not isolated per-operation hardware cost.")
    lines.append(f"- CPU power/perf profile (best-effort): {env.get('cpu_power_profile', 'N/A')}")
    lines.append("- Background workload: not fully controlled by script; user should avoid heavy concurrent workloads for stable measurements. Slow samples were retained.")
    lines.append("")

    lines.append("## 13. Throughput Results")
    lines.append("")
    lines.append("Throughput was measured with a separate fixed-count probe (not inferred from the fastest iteration).")
    lines.append("")
    lines.append("| Parameter set | Operation | Ops counted | Elapsed (s) | Throughput (ops/s) |")
    lines.append("|---|---|---:|---:|---:|")
    for ps in MECHANISM_NAMES:
        tps = throughput_meta.get(ps, {}).get("throughput", {})
        for op in ["keygen", "encaps", "decaps"]:
            t = tps.get(op)
            if not t:
                continue
            lines.append(f"| {ps} | {op} | {t['operations']} | {t['elapsed_s']:.6f} | {t['ops_per_sec']:.2f} |")
    lines.append("")

    lines.append("## 14. Figures and Tables")
    lines.append("")
    for p in figure_paths:
        rel = p.relative_to(PROJECT_ROOT)
        lines.append(f"- `{rel.as_posix()}`")
    lines.append("")

    lines.append("## 15. Failed Trials and Limitations")
    lines.append("")
    any_fail = False
    for s in summary:
        if s["failure_count"] > 0:
            any_fail = True
            lines.append(f"- {s['parameter_set']} {s['operation']}: {s['failure_count']} failures out of {s['n_operations']} ({s['failure_rate']:.4%}).")
    if not any_fail:
        lines.append("- No operation failures were observed in the measured benchmark iterations.")
    for name in MECHANISM_NAMES:
        c = correctness.get(name, {})
        if c.get("failed_trials", 0) > 0 or not c.get("shared_secret_agreement", False):
            lines.append(f"- Correctness issue for {name}: {c.get('error_messages','see correctness CSV')}")
    lines.append("- Process-level CPU/memory sampling is coarse; do not interpret as isolated per-operation memory cost.")
    lines.append("- Results are machine- and build-specific (liboqs build options, CPU frequency scaling, OS scheduler).")
    lines.append("- The repository did not contain `13ExperimentsGuide.md`; this implementation follows the E5 specification provided in the task prompt.")
    lines.append("")

    lines.append("## 16. Interpretation of Actual Findings")
    lines.append("")
    lines.append("The reported values are the actual measured values from this run. Any performance ordering across parameter sets should be interpreted from the summary table above; this report does not assume a trend beyond the observed measurements. Cryptographic sizes are the implementation-reported sizes for the selected ML-KEM parameter sets.")
    lines.append("")

    lines.append("## 17. Reproducibility Details")
    lines.append("")
    lines.append("- Raw CSV: `results/raw/E5_mlkem.csv` (one row per measured operation)")
    lines.append("- Processed summaries: `results/processed/E5_mlkem_summary.csv`, `results/processed/E5_mlkem_sizes.csv`, `results/processed/E5_mlkem_correctness.csv`")
    lines.append("- Environment JSON: `logs/E5_environment.json`")
    lines.append(f"- Run ID: `{run_id}`")
    lines.append("")

    lines.append("## 18. Final E5 Conclusion")
    lines.append("")
    all_ok = all(correctness.get(n, {}).get("shared_secret_agreement") for n in MECHANISM_NAMES if n in sizes_by_ps)
    if all_ok and sizes_by_ps:
        lines.append("E5 completed. Correctness tests passed (shared-secret agreement) for all available tested parameter sets, and benchmark measurements were recorded with monotonic high-resolution timing. See the summary tables and raw CSV for the measured latencies and sizes.")
    else:
        lines.append("E5 did not fully pass. See correctness/failure sections and logs for details; do not treat missing or failed parameter sets as successful benchmarks.")
    lines.append("")
    report_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    run_id = run_id_now()
    hw = detect_hardware()
    lib = get_liboqs_info()
    py_ver = get_python_version()
    hw_label = f"{hw['cpu_model']} ({hw['logical_cores']} logical cores, {hw['ram_gib']} GiB RAM)"

    env = {
        "run_id": run_id,
        "timestamp_utc": utc_now(),
        "hardware": hw,
        "python_version": py_ver,
        "liboqs_version": lib.get("liboqs_version"),
        "oqs_python_version": lib.get("oqs_python_version"),
        "oqs_python_package_version": lib.get("oqs_python_package_version"),
        "enabled_kem_mechanisms": lib.get("enabled_kem_mechanisms"),
        "supported_kem_mechanisms_count": lib.get("supported_kem_mechanisms_count"),
        "cpu_power_profile": cpu_power_profile_note(),
        "git_commit": git_commit_hash(),
        "warmup_count": WARMUP_COUNT,
        "batch_count": BATCH_COUNT,
        "iterations_per_batch": ITERATIONS_PER_BATCH,
        "throughput_ops": THROUGHPUT_OPS,
        "platform": platform.platform(),
    }

    print("=" * 70)
    print("QPriv-ZTA Experiment E5: ML-KEM Benchmark")
    print("=" * 70)
    print(f"Run ID: {run_id}")
    print(f"Hardware: {hw_label}")
    print(f"Python: {py_ver}")
    print(f"liboqs: {env['liboqs_version']}  liboqs-python: {env['oqs_python_version']}")

    # Mechanism availability
    available: list[str] = []
    unavailable: dict[str, str] = {}
    for name in MECHANISM_NAMES:
        ok, err = mechanism_available(name)
        if ok:
            available.append(name)
            print(f"  [OK] {name}")
        else:
            unavailable[name] = err or "unknown error"
            print(f"  [MISS] {name}: {err}")
    env["available_mechanisms"] = available
    env["unavailable_mechanisms"] = unavailable

    if not available:
        (LOGS_DIR / "E5_environment.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
        raise SystemExit("No required ML-KEM mechanisms available; see logs/E5_environment.json")

    # Correctness tests (before benchmarking)
    print("\nRunning correctness tests...")
    correctness = run_correctness_tests(n_trials=20)
    for name, res in correctness.items():
        print(f"  {name}: {res['successful_trials']}/{res['n_trials']} ok, agreement={res['shared_secret_agreement']}")
    env["correctness"] = correctness

    # Abort benchmarking for parameter sets that failed correctness
    bench_targets = [n for n in available if correctness.get(n, {}).get("shared_secret_agreement")]
    failed_correctness = [n for n in available if n not in bench_targets]
    if failed_correctness:
        print(f"WARNING: skipping benchmark for failed correctness sets: {failed_correctness}")
    env["benchmark_targets"] = bench_targets
    env["skipped_due_to_correctness_failure"] = failed_correctness

    # Sizes (from implementation)
    sizes_by_ps: dict[str, dict[str, int]] = {}
    for name in bench_targets:
        sizes_by_ps[name] = measure_sizes(name)
        print(f"  Sizes {name}: {sizes_by_ps[name]}")

    # Benchmark
    all_rows: list[dict[str, Any]] = []
    throughput_meta: dict[str, Any] = {}
    for name in bench_targets:
        print(f"\nBenchmarking {name}...")
        rows, meta = benchmark_parameter_set(
            name, run_id=run_id, sizes=sizes_by_ps[name], hw_label=hw_label,
            liboqs_version=str(env["liboqs_version"]), python_version=py_ver,
        )
        all_rows.extend(rows)
        throughput_meta[name] = meta
        # quick console summary
        for op in ["keygen", "encaps", "decaps"]:
            vals = [r["duration_ms"] for r in rows if r["operation"] == op]
            print(f"  {op}: n={len(vals)} median={statistics.median(vals):.6f} ms p95={float(np.percentile(vals,95)):.6f} ms")

    # Save raw CSV (canonical + per-parameter-set)
    raw_path = RESULTS_RAW / "E5_mlkem.csv"
    write_csv(raw_path, RAW_FIELDNAMES, all_rows)
    for name in bench_targets:
        per = [r for r in all_rows if r["parameter_set"] == name]
        write_csv(RESULTS_RAW / f"E5_mlkem_{name.replace('-', '_')}.csv", RAW_FIELDNAMES, per)

    # Summary
    summary = summarize_rows(all_rows, throughput_meta)
    summary_fields = [
        "parameter_set","operation","n_operations","median_latency_ms","p95_latency_ms","min_latency_ms","max_latency_ms",
        "std_dev_latency_ms","mean_latency_ms","success_count","failure_count","failure_rate",
        "throughput_ops_per_sec","throughput_ops_count","throughput_elapsed_s",
    ]
    write_csv(RESULTS_PROCESSED / "E5_mlkem_summary.csv", summary_fields, summary)

    # Sizes CSV
    size_rows = [{"parameter_set": ps, **sz} for ps, sz in sizes_by_ps.items()]
    write_csv(RESULTS_PROCESSED / "E5_mlkem_sizes.csv",
              ["parameter_set","public_key_size_bytes","secret_key_size_bytes","ciphertext_size_bytes","shared_secret_size_bytes"],
              size_rows)

    # Correctness CSV
    corr_rows = []
    for name in MECHANISM_NAMES:
        c = correctness.get(name, {})
        corr_rows.append({
            "parameter_set": name,
            "n_trials": c.get("n_trials", 0),
            "successful_trials": c.get("successful_trials", 0),
            "failed_trials": c.get("failed_trials", 0),
            "shared_secret_agreement": c.get("shared_secret_agreement", False),
            "error_messages": c.get("error_messages", ""),
        })
    write_csv(RESULTS_PROCESSED / "E5_mlkem_correctness.csv",
              ["parameter_set","n_trials","successful_trials","failed_trials","shared_secret_agreement","error_messages"],
              corr_rows)

    # Figures
    figure_paths = save_latency_figures(summary)
    figure_paths.append(save_distribution_figure(all_rows))
    figure_paths.append(save_size_figure(sizes_by_ps))

    # Environment / report
    env["throughput_meta"] = throughput_meta
    env["sizes"] = sizes_by_ps
    env["summary_counts"] = {f"{s['parameter_set']}:{s['operation']}": s["n_operations"] for s in summary}
    (LOGS_DIR / "E5_environment.json").write_text(json.dumps(env, indent=2, default=str), encoding="utf-8")

    report_path = REPORTS_DIR / "E5_ML-KEM_Benchmark_Report.md"
    write_report(
        report_path=report_path, run_id=run_id, env=env, correctness=correctness,
        summary=summary, sizes_by_ps=sizes_by_ps, throughput_meta=throughput_meta,
        figure_paths=figure_paths,
    )

    # Execution log (text)
    log_lines = [
        f"E5 run {run_id}",
        f"timestamp_utc={env['timestamp_utc']}",
        f"python={py_ver}",
        f"liboqs={env['liboqs_version']}",
        f"liboqs_python={env['oqs_python_version']}",
        f"available={available}",
        f"unavailable={unavailable}",
        f"correctness={json.dumps(correctness)}",
        f"targets={bench_targets}",
        f"raw_csv={raw_path}",
        f"summary_csv={RESULTS_PROCESSED / 'E5_mlkem_summary.csv'}",
        f"report={report_path}",
        "status=success",
    ]
    (LOGS_DIR / "E5_execution.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    print("\nOutputs:")
    print(f"  Raw: {raw_path}")
    print(f"  Summary: {RESULTS_PROCESSED / 'E5_mlkem_summary.csv'}")
    print(f"  Sizes: {RESULTS_PROCESSED / 'E5_mlkem_sizes.csv'}")
    print(f"  Correctness: {RESULTS_PROCESSED / 'E5_mlkem_correctness.csv'}")
    print(f"  Report: {report_path}")
    print(f"  Env: {LOGS_DIR / 'E5_environment.json'}")
    print(f"  Log: {LOGS_DIR / 'E5_execution.log'}")
    print("E5 complete.")


if __name__ == "__main__":
    main()
