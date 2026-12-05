"""Experiment E7: Groth16 benchmark for the verify-not-decode relation.

The harness compiles the Circom circuit, runs a local Groth16 setup, generates
deterministic synthetic vectors, measures witness generation, proving and
verification in-process with snarkjs, and records negative cases at the exact
stage where they fail.  No private witness is written to the result CSV or the
run manifest; witness files live under the ignored ``artifacts/e7/private``
tree.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import psutil
import yaml

from qpriv_zta.crypto.bch import BCH_63_18_21
from qpriv_zta.environment import collect_environment, sha256_file, utc_now_iso
from qpriv_zta.experiments.e7_schema import BENCHMARK_FIELDS, append_csv
from qpriv_zta.experiments.e7_vectors import (
    VectorCase,
    generate_vectors,
    public_tamper_cases,
)
from qpriv_zta.paths import REPO_ROOT, ensure_directory

EXPERIMENT_ID = "E7"
TIMER_NAME = "time.perf_counter_ns"
DEFAULT_CONFIG = REPO_ROOT / "configs" / "e7_config.yaml"
NODE_BRIDGE = REPO_ROOT / "scripts" / "e7_snarkjs.js"
SNARKJS_CLI = REPO_ROOT / "circuits" / "node_modules" / "snarkjs" / "build" / "cli.cjs"
CIRCOM_BIN = REPO_ROOT / "tools" / "bin" / "circom.exe"
SNARKJS_PACKAGE = REPO_ROOT / "circuits" / "node_modules" / "snarkjs" / "package.json"


# ---------------------------------------------------------------------------
# Configuration and process helpers
# ---------------------------------------------------------------------------


def load_config(path: Path = DEFAULT_CONFIG) -> dict[str, Any]:
    """Load and validate the frozen E7 configuration."""
    path = Path(path)
    with path.open("r", encoding="utf-8") as handle:
        config = yaml.safe_load(handle)
    if not isinstance(config, dict):
        raise ValueError("E7 configuration must be a YAML mapping")
    for section in ("experiment", "circuit", "bch", "commitment", "setup", "paths"):
        if section not in config or not isinstance(config[section], dict):
            raise ValueError(f"E7 configuration is missing section {section!r}")
    experiment = config["experiment"]
    for key in (
        "witness_iterations",
        "prove_iterations",
        "verify_iterations",
        "tamper_trials",
    ):
        if int(experiment.get(key, 0)) < 1:
            raise ValueError(f"experiment.{key} must be at least 1")
    for key in ("witness_warmup", "prove_warmup", "verify_warmup"):
        if int(experiment.get(key, -1)) < 0:
            raise ValueError(f"experiment.{key} must not be negative")
    if experiment.get("timer", TIMER_NAME) != TIMER_NAME:
        raise ValueError(f"experiment.timer must be {TIMER_NAME!r}")
    bch = config["bch"]
    expected_bch = {
        "n": BCH_63_18_21.n,
        "k": BCH_63_18_21.k,
        "t": BCH_63_18_21.t,
        "d": BCH_63_18_21.minimum_distance,
    }
    for key, expected in expected_bch.items():
        if int(bch.get(key, -1)) != expected:
            raise ValueError(
                f"bch.{key} is {bch.get(key)!r}, but the frozen BCH code requires {expected}"
            )
    if str(bch.get("generator_polynomial_bits")) != BCH_63_18_21.generator_polynomial_bits:
        raise ValueError("bch.generator_polynomial_bits does not match the frozen code")
    public_signals = config["circuit"].get("public_signals")
    if not isinstance(public_signals, list) or len(public_signals) != 9:
        raise ValueError("circuit.public_signals must list the nine public signals")
    return config


def make_run_id(now: datetime | None = None) -> str:
    """Create a sortable, unique run identifier."""
    moment = now or datetime.now(timezone.utc)
    return f"{EXPERIMENT_ID}-{moment.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"


def _relative(path: Path, root: Path = REPO_ROOT) -> str:
    try:
        return str(Path(path).resolve().relative_to(root.resolve()))
    except ValueError:
        return str(Path(path).resolve())


_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _clean_output(value: str, limit: int = 500) -> str:
    """Strip ANSI escapes and collapse whitespace for CSV notes."""
    return " ".join(_ANSI_ESCAPE.sub("", value).split())[:limit]


@dataclass(frozen=True)
class ChildResult:
    """Outcome and resource usage of one child process."""

    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: float
    peak_rss_mb: float


def _run_process(
    command: Sequence[str],
    *,
    cwd: Path,
    payload: str | None = None,
    timeout: float = 3600.0,
    env: dict[str, str] | None = None,
) -> ChildResult:
    """Run a child process and track its peak working set.

    On Windows, ``peak_wset`` is the process lifetime peak.  On other platforms
    the monitor falls back to RSS.  The value is reported per batch, not per
    iteration, because a single Node process executes each benchmark loop.
    """
    started = time.perf_counter_ns()
    process = subprocess.Popen(
        list(command),
        cwd=str(cwd),
        stdin=subprocess.PIPE if payload is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    peak_bytes = 0
    stop = threading.Event()

    def monitor() -> None:
        nonlocal peak_bytes
        try:
            watched = psutil.Process(process.pid)
        except psutil.Error:
            return
        while not stop.is_set():
            try:
                info = watched.memory_info()
                value = int(getattr(info, "peak_wset", info.rss))
                if value > peak_bytes:
                    peak_bytes = value
            except psutil.Error:
                break
            stop.wait(0.02)

    monitor_thread = threading.Thread(target=monitor, daemon=True)
    monitor_thread.start()
    try:
        stdout, stderr = process.communicate(input=payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate()
        raise
    finally:
        stop.set()
        monitor_thread.join(timeout=1.0)
    duration_ms = (time.perf_counter_ns() - started) / 1_000_000.0
    return ChildResult(
        command=list(command),
        returncode=int(process.returncode),
        stdout=stdout or "",
        stderr=stderr or "",
        duration_ms=duration_ms,
        peak_rss_mb=round(peak_bytes / (1024 * 1024), 3),
    )


def _node_request(
    request: dict[str, Any], *, timeout: float = 3600.0
) -> tuple[ChildResult, dict[str, Any]]:
    result = _run_process(
        ["node", str(NODE_BRIDGE)],
        cwd=REPO_ROOT,
        payload=json.dumps(request),
        timeout=timeout,
    )
    try:
        response = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "snarkjs bridge returned invalid JSON; "
            f"exit={result.returncode}, stderr={result.stderr[:500]!r}, "
            f"stdout={result.stdout[:500]!r}"
        ) from exc
    if not isinstance(response, dict):
        raise RuntimeError("snarkjs bridge response is not a JSON object")
    return result, response


def _snarkjs(config: dict[str, Any], *arguments: str, timeout: float = 3600.0) -> ChildResult:
    return _run_process(
        ["node", str(SNARKJS_CLI), *arguments],
        cwd=REPO_ROOT,
        timeout=timeout,
    )


def _tool_versions() -> dict[str, str]:
    circom_version = ""
    if CIRCOM_BIN.exists():
        result = _run_process([str(CIRCOM_BIN), "--version"], cwd=REPO_ROOT, timeout=60)
        match = re.search(r"circom compiler\s+([0-9.]+)", result.stdout + result.stderr)
        if match:
            circom_version = match.group(1)
    snarkjs_version = ""
    if SNARKJS_PACKAGE.exists():
        snarkjs_version = str(json.loads(SNARKJS_PACKAGE.read_text(encoding="utf-8"))["version"])
    node_version = ""
    try:
        result = subprocess.run(
            ["node", "--version"], capture_output=True, text=True, timeout=10
        )
        node_version = result.stdout.strip().lstrip("v")
    except (OSError, subprocess.SubprocessError):
        pass
    return {
        "circom": circom_version,
        "snarkjs": snarkjs_version,
        "node": node_version,
    }


def _require_file(path: Path, description: str) -> Path:
    if not path.exists():
        raise FileNotFoundError(f"{description} not found: {path}")
    return path


def _parse_r1cs_info(text: str) -> dict[str, Any]:
    patterns = {
        "curve": r"Curve:\s*(\S+)",
        "wires": r"# of Wires:\s*(\d+)",
        "constraints": r"# of Constraints:\s*(\d+)",
        "private_inputs": r"# of Private Inputs:\s*(\d+)",
        "public_inputs": r"# of Public Inputs:\s*(\d+)",
        "labels": r"# of Labels:\s*(\d+)",
        "outputs": r"# of Outputs:\s*(\d+)",
    }
    parsed: dict[str, Any] = {}
    for key, pattern in patterns.items():
        match = re.search(pattern, text)
        if match:
            value = match.group(1)
            parsed[key] = value if key == "curve" else int(value)
    required = {"wires", "constraints", "private_inputs", "public_inputs"}
    missing = required.difference(parsed)
    if missing:
        raise RuntimeError(f"could not parse R1CS info fields: {sorted(missing)}")
    return parsed


# ---------------------------------------------------------------------------
# Rows
# ---------------------------------------------------------------------------


def _base_row(
    *,
    run_id: str,
    config: dict[str, Any],
    environment: dict[str, Any],
    metadata: dict[str, Any],
    phase: str,
    operation: str,
    iteration: int,
    case_id: str = "",
    case_description: str = "",
    notes: str = "",
) -> dict[str, Any]:
    bch = config["bch"]
    return {
        "run_id": run_id,
        "timestamp": utc_now_iso(),
        "experiment_id": EXPERIMENT_ID,
        "backend": "snarkjs",
        "backend_version": metadata.get("snarkjs_version", ""),
        "circom_version": metadata.get("circom_version", ""),
        "snarkjs_version": metadata.get("snarkjs_version", ""),
        "circuit_hash": metadata.get("circuit_sha256", ""),
        "n": int(bch["n"]),
        "k": int(bch["k"]),
        "t": int(bch["t"]),
        "constraints": metadata.get("constraints", ""),
        "public_signals": metadata.get("public_inputs", ""),
        "private_signals": metadata.get("private_inputs", ""),
        "wires": metadata.get("wires", ""),
        "phase": phase,
        "operation": operation,
        "iteration": iteration,
        "duration_ms": "",
        "proof_bytes": "",
        "vk_bytes": metadata.get("vk_bytes", ""),
        "pk_bytes": metadata.get("zkey_bytes", ""),
        "peak_rss_mb": "",
        "valid": "",
        "failure_stage": "",
        "seed": int(config["experiment"].get("random_seed", 0)),
        "os": environment.get("os", ""),
        "cpu": environment.get("cpu", ""),
        "notes": notes,
        "case_id": case_id,
        "case_description": case_description,
        "proof_sha256": "",
        "public_signals_sha256": "",
    }


def _finish(
    row: dict[str, Any],
    *,
    duration_ms: float,
    valid: bool,
    peak_rss_mb: float | None = None,
    failure_stage: str = "",
    proof_bytes: int | None = None,
    proof_sha256: str = "",
    public_signals_sha256: str = "",
    notes: str | None = None,
) -> dict[str, Any]:
    row["duration_ms"] = round(float(duration_ms), 6)
    row["valid"] = bool(valid)
    row["failure_stage"] = failure_stage
    if peak_rss_mb is not None:
        row["peak_rss_mb"] = peak_rss_mb
    if proof_bytes is not None:
        row["proof_bytes"] = int(proof_bytes)
    if proof_sha256:
        row["proof_sha256"] = proof_sha256
    if public_signals_sha256:
        row["public_signals_sha256"] = public_signals_sha256
    if notes is not None:
        row["notes"] = notes
    return row


# ---------------------------------------------------------------------------
# Compile and setup
# ---------------------------------------------------------------------------


def _circuit_paths(config: dict[str, Any]) -> dict[str, Path]:
    setup = config["setup"]
    return {
        "source": REPO_ROOT / config["circuit"]["source"],
        "generator": REPO_ROOT / config["circuit"]["generator"],
        "build_dir": REPO_ROOT / setup["build_dir"],
        "setup_dir": REPO_ROOT / setup["setup_dir"],
        "r1cs": REPO_ROOT / setup["r1cs"],
        "wasm": REPO_ROOT / setup["wasm"],
        "ptau": REPO_ROOT / setup["ptau"],
        "zkey_initial": REPO_ROOT / setup["zkey_initial"],
        "zkey": REPO_ROOT / setup["zkey"],
        "vk": REPO_ROOT / setup["vk"],
    }


def compile_circuit(
    *,
    config: dict[str, Any],
    run_id: str,
    environment: dict[str, Any],
    metadata: dict[str, Any],
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate and compile the circuit; return measured R1CS metadata."""
    paths = _circuit_paths(config)
    ensure_directory(paths["build_dir"])

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    generation = _run_process(
        [sys.executable, str(paths["generator"])],
        cwd=REPO_ROOT,
        timeout=300,
        env=env,
    )
    row = _base_row(
        run_id=run_id,
        config=config,
        environment=environment,
        metadata=metadata,
        phase="compile",
        operation="circuit_generate",
        iteration=0,
        notes="deterministic generator; source is committed",
    )
    rows.append(
        _finish(
            row,
            duration_ms=generation.duration_ms,
            valid=generation.returncode == 0,
            peak_rss_mb=generation.peak_rss_mb,
            failure_stage="" if generation.returncode == 0 else "circuit_generation",
            notes=_clean_output(generation.stdout + generation.stderr, 300),
        )
    )
    if generation.returncode != 0:
        raise RuntimeError(f"circuit generation failed: {generation.stderr[:1000]}")

    compilation = _run_process(
        [
            str(CIRCOM_BIN),
            str(paths["source"]),
            "--r1cs",
            "--wasm",
            "--sym",
            "-l",
            str(REPO_ROOT / "circuits" / "node_modules"),
            "-o",
            str(paths["build_dir"]),
        ],
        cwd=REPO_ROOT,
        timeout=600,
    )
    row = _base_row(
        run_id=run_id,
        config=config,
        environment=environment,
        metadata=metadata,
        phase="compile",
        operation="circuit_compile",
        iteration=0,
        notes="circom --r1cs --wasm --sym",
    )
    rows.append(
        _finish(
            row,
            duration_ms=compilation.duration_ms,
            valid=compilation.returncode == 0,
            peak_rss_mb=compilation.peak_rss_mb,
            failure_stage="" if compilation.returncode == 0 else "circuit_compile",
            notes=_clean_output(compilation.stdout + compilation.stderr, 300),
        )
    )
    if compilation.returncode != 0:
        raise RuntimeError(f"circom compilation failed: {compilation.stderr[:1000]}")

    info = _snarkjs(config, "r1cs", "info", str(paths["r1cs"]), timeout=300)
    parsed = _parse_r1cs_info(info.stdout)
    row = _base_row(
        run_id=run_id,
        config=config,
        environment=environment,
        metadata=metadata,
        phase="compile",
        operation="r1cs_info",
        iteration=0,
        notes="snarkjs r1cs info",
    )
    rows.append(
        _finish(
            row,
            duration_ms=info.duration_ms,
            valid=info.returncode == 0,
            peak_rss_mb=info.peak_rss_mb,
            failure_stage="" if info.returncode == 0 else "r1cs_info",
            notes=(
                f"constraints={parsed.get('constraints')} wires={parsed.get('wires')} "
                f"public={parsed.get('public_inputs')} private={parsed.get('private_inputs')}"
            ),
        )
    )
    if info.returncode != 0:
        raise RuntimeError(f"r1cs info failed: {info.stderr[:1000]}")

    metadata.update(
        {
            "curve": parsed.get("curve", ""),
            "constraints": parsed["constraints"],
            "wires": parsed["wires"],
            "public_inputs": parsed["public_inputs"],
            "private_inputs": parsed["private_inputs"],
            "labels": parsed.get("labels", ""),
            "outputs": parsed.get("outputs", ""),
            "circuit_source": _relative(paths["source"]),
            "circuit_sha256": sha256_file(paths["source"]),
            "circuit_bytes": paths["source"].stat().st_size,
            "r1cs_sha256": sha256_file(paths["r1cs"]),
            "r1cs_bytes": paths["r1cs"].stat().st_size,
            "wasm_sha256": sha256_file(paths["wasm"]),
            "wasm_bytes": paths["wasm"].stat().st_size,
        }
    )
    return metadata


def verify_bch_parameters(
    *,
    config: dict[str, Any],
    run_id: str,
    environment: dict[str, Any],
    metadata: dict[str, Any],
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Recompute the frozen BCH parameters, including exact minimum distance."""
    started = time.perf_counter_ns()
    code = BCH_63_18_21
    frozen = config["bch"]
    minimum_distance = code.minimum_distance_exhaustive()
    checks = {
        "generator_polynomial_matches": (
            code.generator_polynomial_bits
            == str(frozen["generator_polynomial_bits"])
        ),
        "generator_degree": len(code.generator_polynomial) - 1,
        "parity_check_rows": len(code.parity_check_matrix),
        "parity_check_row_weights": sorted(
            {sum(row) for row in code.parity_check_matrix}
        ),
        "minimum_distance_exhaustive": minimum_distance,
        "minimum_distance_matches": minimum_distance == code.minimum_distance,
    }
    duration_ms = (time.perf_counter_ns() - started) / 1_000_000.0
    valid = bool(
        checks["generator_polynomial_matches"]
        and checks["generator_degree"] == code.n - code.k
        and checks["parity_check_rows"] == code.n - code.k
        and checks["minimum_distance_matches"]
    )
    row = _base_row(
        run_id=run_id,
        config=config,
        environment=environment,
        metadata=metadata,
        phase="compile",
        operation="bch_verify",
        iteration=0,
        notes=(
            "recomputed generator polynomial and exact minimum distance by "
            "enumerating all 2^18 codewords in Gray-code order"
        ),
    )
    rows.append(
        _finish(
            row,
            duration_ms=duration_ms,
            valid=valid,
            failure_stage="" if valid else "bch_parameter_mismatch",
            notes=(
                f"d={minimum_distance}, rows={checks['parity_check_rows']}, "
                f"row_weights={checks['parity_check_row_weights']}"
            ),
        )
    )
    if not valid:
        raise RuntimeError(f"frozen BCH parameter verification failed: {checks}")
    metadata["bch_verification"] = checks
    metadata["bch_minimum_distance"] = minimum_distance
    return checks


def _parse_contribution_hash(text: str) -> str:
    """Extract the 16-word zkey contribution hash from snarkjs output.

    snarkjs versions differ in how they label the phase-2 contribution:
    some print ``Contribution Hash:`` and others print
    ``contribution #1 <name>:`` followed by four lines of four words.
    """
    lines = text.splitlines()
    for index, line in enumerate(lines):
        lowered = line.lower()
        if "contribution hash:" not in lowered and "contribution #" not in lowered:
            continue
        words: list[str] = []
        for following in lines[index + 1 : index + 6]:
            words.extend(re.findall(r"\b[0-9a-fA-F]{8}\b", following))
            if len(words) >= 16:
                return "".join(word.lower() for word in words[:16])
    return ""


def run_setup(
    *,
    config: dict[str, Any],
    run_id: str,
    environment: dict[str, Any],
    metadata: dict[str, Any],
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run the local Groth16 phase-2 setup and a wrong-setup control."""
    paths = _circuit_paths(config)
    setup = config["setup"]
    _require_file(paths["ptau"], "powers-of-tau file")
    _require_file(paths["r1cs"], "R1CS file")
    for stale in (paths["zkey_initial"], paths["zkey"], paths["vk"]):
        if stale.exists():
            stale.unlink()
    wrong_zkey = paths["setup_dir"] / "qpriv_auth_wrong.zkey"
    wrong_vk = paths["setup_dir"] / "verification_key_wrong.json"
    for stale in (wrong_zkey, wrong_vk):
        if stale.exists():
            stale.unlink()

    def step(
        operation: str,
        command: list[str],
        *,
        timeout: float = 1800.0,
        notes: str = "",
    ) -> ChildResult:
        result = _run_process(command, cwd=REPO_ROOT, timeout=timeout)
        row = _base_row(
            run_id=run_id,
            config=config,
            environment=environment,
            metadata=metadata,
            phase="setup",
            operation=operation,
            iteration=0,
            notes=notes,
        )
        rows.append(
            _finish(
                row,
                duration_ms=result.duration_ms,
                valid=result.returncode == 0,
                peak_rss_mb=result.peak_rss_mb,
                failure_stage="" if result.returncode == 0 else "setup",
                notes=_clean_output(notes + " | " + result.stdout + result.stderr, 500),
            )
        )
        if result.returncode != 0:
            raise RuntimeError(f"{operation} failed: {result.stderr[:2000]}")
        return result

    step("ptau_verify", ["node", str(SNARKJS_CLI), "powersoftau", "verify", str(paths["ptau"])])
    step(
        "groth16_setup",
        [
            "node",
            str(SNARKJS_CLI),
            "groth16",
            "setup",
            str(paths["r1cs"]),
            str(paths["ptau"]),
            str(paths["zkey_initial"]),
        ],
    )
    contribution_entropy = secrets.token_hex(32)
    step(
        "zkey_contribute",
        [
            "node",
            str(SNARKJS_CLI),
            "zkey",
            "contribute",
            str(paths["zkey_initial"]),
            str(paths["zkey"]),
            f"--name={setup['contribution_name']}",
            f"-e={contribution_entropy}",
        ],
        notes="single local contribution; entropy is not recorded",
    )
    verify = step(
        "zkey_verify",
        [
            "node",
            str(SNARKJS_CLI),
            "zkey",
            "verify",
            str(paths["r1cs"]),
            str(paths["ptau"]),
            str(paths["zkey"]),
        ],
    )
    step(
        "vk_export",
        [
            "node",
            str(SNARKJS_CLI),
            "zkey",
            "export",
            "verificationkey",
            str(paths["zkey"]),
            str(paths["vk"]),
        ],
    )

    # A second contribution from the same initial zkey is a valid setup for the
    # same circuit but a different proving/verification key.  A proof from the
    # first setup must not verify under the second verification key.
    wrong_entropy = secrets.token_hex(32)
    step(
        "zkey_contribute_wrong_setup",
        [
            "node",
            str(SNARKJS_CLI),
            "zkey",
            "contribute",
            str(paths["zkey_initial"]),
            str(wrong_zkey),
            "--name=E7 wrong-setup control",
            f"-e={wrong_entropy}",
        ],
        notes="negative-control setup; entropy is not recorded",
    )
    step(
        "vk_export_wrong_setup",
        [
            "node",
            str(SNARKJS_CLI),
            "zkey",
            "export",
            "verificationkey",
            str(wrong_zkey),
            str(wrong_vk),
        ],
    )

    contribution_hash = _parse_contribution_hash(verify.stdout + verify.stderr)

    return {
        "setup_mode": "local_single_machine",
        "setup_contribution_name": str(setup["contribution_name"]),
        "setup_contribution_hash": contribution_hash,
        "ptau_power": int(setup["ptau_power"]),
        "ptau_provenance": str(setup["ptau_provenance"]),
        "ptau_sha256": sha256_file(paths["ptau"]),
        "ptau_bytes": paths["ptau"].stat().st_size,
        "zkey_sha256": sha256_file(paths["zkey"]),
        "zkey_bytes": paths["zkey"].stat().st_size,
        "zkey_initial_sha256": sha256_file(paths["zkey_initial"]),
        "zkey_initial_bytes": paths["zkey_initial"].stat().st_size,
        "vk_sha256": sha256_file(paths["vk"]),
        "vk_bytes": paths["vk"].stat().st_size,
        "wrong_zkey_sha256": sha256_file(wrong_zkey),
        "wrong_vk_sha256": sha256_file(wrong_vk),
        "wrong_vk_bytes": wrong_vk.stat().st_size,
        "wrong_vk": _relative(wrong_vk),
    }


def read_existing_setup(config: dict[str, Any]) -> dict[str, Any]:
    """Read provenance for an existing setup when ``--skip-setup`` is used."""
    paths = _circuit_paths(config)
    for path, description in (
        (paths["ptau"], "powers-of-tau file"),
        (paths["zkey"], "proving key"),
        (paths["vk"], "verification key"),
    ):
        _require_file(path, description)
    wrong_vk = paths["setup_dir"] / "verification_key_wrong.json"
    wrong_zkey = paths["setup_dir"] / "qpriv_auth_wrong.zkey"
    return {
        "setup_mode": "reused_existing_local_setup",
        "setup_contribution_name": str(config["setup"]["contribution_name"]),
        "setup_contribution_hash": "",
        "ptau_power": int(config["setup"]["ptau_power"]),
        "ptau_provenance": str(config["setup"]["ptau_provenance"]),
        "ptau_sha256": sha256_file(paths["ptau"]),
        "ptau_bytes": paths["ptau"].stat().st_size,
        "zkey_sha256": sha256_file(paths["zkey"]),
        "zkey_bytes": paths["zkey"].stat().st_size,
        "zkey_initial_sha256": (
            sha256_file(paths["zkey_initial"]) if paths["zkey_initial"].exists() else ""
        ),
        "zkey_initial_bytes": (
            paths["zkey_initial"].stat().st_size if paths["zkey_initial"].exists() else ""
        ),
        "vk_sha256": sha256_file(paths["vk"]),
        "vk_bytes": paths["vk"].stat().st_size,
        "wrong_zkey_sha256": sha256_file(wrong_zkey) if wrong_zkey.exists() else "",
        "wrong_vk_sha256": sha256_file(wrong_vk) if wrong_vk.exists() else "",
        "wrong_vk_bytes": wrong_vk.stat().st_size if wrong_vk.exists() else "",
        "wrong_vk": _relative(wrong_vk) if wrong_vk.exists() else "",
    }


# ---------------------------------------------------------------------------
# Vector and benchmark helpers
# ---------------------------------------------------------------------------


def _write_json(path: Path, value: Any) -> None:
    ensure_directory(path.parent)
    path.write_text(json.dumps(value), encoding="utf-8")


def _vector_record(case: VectorCase) -> dict[str, Any]:
    """Return the public, non-secret description of one vector."""
    return {
        "case_id": case.case_id,
        "description": case.description,
        "expected_valid": case.expected_valid,
        "public_signals": case.public_json(),
        "metadata": case.metadata,
    }


def run_witness_benchmark(
    *,
    case: VectorCase,
    config: dict[str, Any],
    run_id: str,
    environment: dict[str, Any],
    metadata: dict[str, Any],
    private_dir: Path,
    witness_dir: Path,
    rows: list[dict[str, Any]],
) -> Path | None:
    """Benchmark witness generation for one valid vector."""
    input_path = private_dir / f"{case.case_id}.input.json"
    witness_path = witness_dir / f"{case.case_id}.wtns"
    _write_json(input_path, case.witness)
    experiment = config["experiment"]
    request = {
        "mode": "witness",
        "wasm": str(_circuit_paths(config)["wasm"]),
        "input": str(input_path),
        "wtns": str(witness_path),
        "iterations": int(experiment["witness_iterations"]),
        "warmup": int(experiment["witness_warmup"]),
    }
    result, response = _node_request(request)
    if not response.get("ok"):
        row = _base_row(
            run_id=run_id,
            config=config,
            environment=environment,
            metadata=metadata,
            phase="witness",
            operation="witness_generate",
            iteration=0,
            case_id=case.case_id,
            case_description=case.description,
            notes="unexpected witness failure for a valid vector",
        )
        rows.append(
            _finish(
                row,
                duration_ms=result.duration_ms,
                valid=False,
                peak_rss_mb=result.peak_rss_mb,
                failure_stage="witness_generation",
                notes=str(response.get("error", ""))[:500],
            )
        )
        return None

    timings = [float(value) for value in response["timings_ms"]]
    for index, duration in enumerate(timings):
        row = _base_row(
            run_id=run_id,
            config=config,
            environment=environment,
            metadata=metadata,
            phase="witness",
            operation="witness_generate",
            iteration=index,
            case_id=case.case_id,
            case_description=case.description,
            notes=(
                "in-process snarkjs wtns.calculate; batch peak RSS includes "
                "wasm compilation and witness file write"
            ),
        )
        rows.append(
            _finish(
                row,
                duration_ms=duration,
                valid=True,
                peak_rss_mb=result.peak_rss_mb,
            )
        )

    check = _snarkjs(
        config,
        "wtns",
        "check",
        str(_circuit_paths(config)["r1cs"]),
        str(witness_path),
        timeout=300,
    )
    combined = check.stdout + check.stderr
    check_ok = check.returncode == 0 and "WITNESS IS CORRECT" in combined.upper()
    row = _base_row(
        run_id=run_id,
        config=config,
        environment=environment,
        metadata=metadata,
        phase="witness",
        operation="witness_check",
        iteration=0,
        case_id=case.case_id,
        case_description=case.description,
        notes="snarkjs wtns check against the R1CS",
    )
    rows.append(
        _finish(
            row,
            duration_ms=check.duration_ms,
            valid=check_ok,
            peak_rss_mb=check.peak_rss_mb,
            failure_stage="" if check_ok else "witness_check",
            notes=_clean_output(combined, 300),
        )
    )
    return witness_path if check_ok else None


def run_negative_witness(
    *,
    case: VectorCase,
    config: dict[str, Any],
    run_id: str,
    environment: dict[str, Any],
    metadata: dict[str, Any],
    private_dir: Path,
    witness_dir: Path,
    rows: list[dict[str, Any]],
) -> bool:
    """Run one expected-invalid witness; return True when it was rejected."""
    input_path = private_dir / f"{case.case_id}.input.json"
    witness_path = witness_dir / f"{case.case_id}.wtns"
    _write_json(input_path, case.witness)
    request = {
        "mode": "witness",
        "wasm": str(_circuit_paths(config)["wasm"]),
        "input": str(input_path),
        "wtns": str(witness_path),
        "iterations": 1,
        "warmup": 0,
    }
    result, response = _node_request(request)
    rejected = not response.get("ok")
    row = _base_row(
        run_id=run_id,
        config=config,
        environment=environment,
        metadata=metadata,
        phase="negative",
        operation="witness_reject",
        iteration=0,
        case_id=case.case_id,
        case_description=case.description,
        notes=(
            "expected rejection at witness generation"
            if rejected
            else "expected-invalid vector unexpectedly produced a witness"
        ),
    )
    rows.append(
        _finish(
            row,
            duration_ms=result.duration_ms,
            valid=not rejected,
            peak_rss_mb=result.peak_rss_mb,
            failure_stage="witness_generation" if rejected else "unexpected_witness_success",
            notes=(
                str(response.get("error", ""))[:500]
                if rejected
                else "security check failed: witness generated for an invalid vector"
            ),
        )
    )
    return rejected


def run_prove_benchmark(
    *,
    case: VectorCase,
    witness_path: Path,
    config: dict[str, Any],
    run_id: str,
    environment: dict[str, Any],
    metadata: dict[str, Any],
    proof_dir: Path,
    rows: list[dict[str, Any]],
) -> tuple[Path, Path] | None:
    """Benchmark proof generation for one valid witness."""
    paths = _circuit_paths(config)
    proof_path = proof_dir / f"{case.case_id}.proof.json"
    public_path = proof_dir / f"{case.case_id}.public.json"
    experiment = config["experiment"]
    request = {
        "mode": "prove",
        "zkey": str(paths["zkey"]),
        "wtns": str(witness_path),
        "proof": str(proof_path),
        "public": str(public_path),
        "iterations": int(experiment["prove_iterations"]),
        "warmup": int(experiment["prove_warmup"]),
    }
    result, response = _node_request(request, timeout=7200)
    if not response.get("ok"):
        row = _base_row(
            run_id=run_id,
            config=config,
            environment=environment,
            metadata=metadata,
            phase="prove",
            operation="proof_generate",
            iteration=0,
            case_id=case.case_id,
            case_description=case.description,
            notes="unexpected proving failure for a valid witness",
        )
        rows.append(
            _finish(
                row,
                duration_ms=result.duration_ms,
                valid=False,
                peak_rss_mb=result.peak_rss_mb,
                failure_stage="proof_generation",
                notes=str(response.get("error", ""))[:500],
            )
        )
        return None

    returned_public = [str(value) for value in response.get("public_signals", [])]
    expected_public = case.public_json()
    public_match = returned_public == expected_public
    proof_digests = [str(value) for value in response.get("proof_sha256", [])]
    public_digests = [
        str(value) for value in response.get("public_signals_sha256", [])
    ]
    timings = [float(value) for value in response["timings_ms"]]
    for index, duration in enumerate(timings):
        row = _base_row(
            run_id=run_id,
            config=config,
            environment=environment,
            metadata=metadata,
            phase="prove",
            operation="proof_generate",
            iteration=index,
            case_id=case.case_id,
            case_description=case.description,
            notes=(
                "in-process snarkjs groth16.prove; includes zkey and witness "
                "file reads, excludes Node startup"
            ),
        )
        rows.append(
            _finish(
                row,
                duration_ms=duration,
                valid=public_match,
                peak_rss_mb=result.peak_rss_mb,
                failure_stage="" if public_match else "public_signal_mismatch",
                proof_bytes=int(response["proof_bytes"]),
                proof_sha256=(
                    proof_digests[index] if index < len(proof_digests) else ""
                ),
                public_signals_sha256=(
                    public_digests[index] if index < len(public_digests) else ""
                ),
            )
        )
    return (proof_path, public_path) if public_match else None


def run_verify_benchmark(
    *,
    case: VectorCase,
    proof_path: Path,
    public_path: Path,
    config: dict[str, Any],
    run_id: str,
    environment: dict[str, Any],
    metadata: dict[str, Any],
    rows: list[dict[str, Any]],
) -> bool:
    """Benchmark proof verification for one valid proof."""
    paths = _circuit_paths(config)
    experiment = config["experiment"]
    request = {
        "mode": "verify",
        "vk": str(paths["vk"]),
        "proof": str(proof_path),
        "public": str(public_path),
        "iterations": int(experiment["verify_iterations"]),
        "warmup": int(experiment["verify_warmup"]),
    }
    result, response = _node_request(request, timeout=7200)
    verified = bool(response.get("ok") and response.get("verified"))
    timings = [float(value) for value in response.get("timings_ms", [])]
    if not timings:
        row = _base_row(
            run_id=run_id,
            config=config,
            environment=environment,
            metadata=metadata,
            phase="verify",
            operation="proof_verify",
            iteration=0,
            case_id=case.case_id,
            case_description=case.description,
            notes="verification did not run",
        )
        rows.append(
            _finish(
                row,
                duration_ms=result.duration_ms,
                valid=False,
                peak_rss_mb=result.peak_rss_mb,
                failure_stage="verification",
                notes=str(response.get("error", ""))[:500],
            )
        )
        return False
    proof_digest = sha256_file(proof_path)
    public_digest = sha256_file(public_path)
    for index, duration in enumerate(timings):
        row = _base_row(
            run_id=run_id,
            config=config,
            environment=environment,
            metadata=metadata,
            phase="verify",
            operation="proof_verify",
            iteration=index,
            case_id=case.case_id,
            case_description=case.description,
            notes="in-process snarkjs groth16.verify; excludes Node startup",
        )
        rows.append(
            _finish(
                row,
                duration_ms=duration,
                valid=verified,
                peak_rss_mb=result.peak_rss_mb,
                failure_stage="" if verified else "verification",
                proof_bytes=proof_path.stat().st_size,
                proof_sha256=proof_digest,
                public_signals_sha256=public_digest,
            )
        )
    return verified


def _verify_public_file(
    *,
    vk_path: Path,
    proof_path: Path,
    public_path: Path,
) -> tuple[ChildResult, dict[str, Any]]:
    return _node_request(
        {
            "mode": "verify-case",
            "vk": str(vk_path),
            "proof": str(proof_path),
            "public": str(public_path),
        }
    )


def run_tamper_cases(
    *,
    base_case: VectorCase,
    proof_path: Path,
    config: dict[str, Any],
    run_id: str,
    environment: dict[str, Any],
    metadata: dict[str, Any],
    private_dir: Path,
    rows: list[dict[str, Any]],
) -> dict[str, bool]:
    """Verify the control proof and every tampered public input."""
    paths = _circuit_paths(config)
    public_tamper_passed = True
    proof_tamper_passed = True
    wrong_setup_passed = True
    base_public_path = private_dir / f"{base_case.case_id}.public.json"
    _write_json(base_public_path, base_case.public_json())

    control_result, control_response = _verify_public_file(
        vk_path=paths["vk"], proof_path=proof_path, public_path=base_public_path
    )
    control_ok = bool(control_response.get("ok") and control_response.get("verified"))
    row = _base_row(
        run_id=run_id,
        config=config,
        environment=environment,
        metadata=metadata,
        phase="negative",
        operation="verify_control",
        iteration=0,
        case_id=f"{base_case.case_id}_control",
        case_description="valid proof verified against its own public signals",
        notes="positive control for the tamper matrix",
    )
    rows.append(
        _finish(
            row,
            duration_ms=control_result.duration_ms,
            valid=control_ok,
            peak_rss_mb=control_result.peak_rss_mb,
            failure_stage="" if control_ok else "verification",
            proof_bytes=proof_path.stat().st_size,
            proof_sha256=sha256_file(proof_path),
            public_signals_sha256=sha256_file(base_public_path),
        )
    )
    for case_id, field, tampered_public, description in public_tamper_cases(
        base_case=base_case
    ):
        public_path = private_dir / f"{case_id}.public.json"
        _write_json(public_path, tampered_public)
        result, response = _verify_public_file(
            vk_path=paths["vk"], proof_path=proof_path, public_path=public_path
        )
        observed = bool(response.get("ok") and response.get("verified"))
        if observed:
            public_tamper_passed = False
        row = _base_row(
            run_id=run_id,
            config=config,
            environment=environment,
            metadata=metadata,
            phase="negative",
            operation="verify_tampered_public",
            iteration=0,
            case_id=case_id,
            case_description=description,
            notes=(
                f"modified field: {field}; expected rejection; "
                + ("rejected" if not observed else "ACCEPTED (security check failed)")
            ),
        )
        rows.append(
            _finish(
                row,
                duration_ms=result.duration_ms,
                valid=observed,
                peak_rss_mb=result.peak_rss_mb,
                failure_stage="" if not observed else "SECURITY_FAILURE",
                proof_bytes=proof_path.stat().st_size,
                proof_sha256=sha256_file(proof_path),
                public_signals_sha256=sha256_file(public_path),
            )
        )

    # Modified proof point: the verification equation must reject it.
    proof = json.loads(proof_path.read_text(encoding="utf-8"))
    tampered_proof = json.loads(json.dumps(proof))
    tampered_proof["pi_a"][0] = str(int(tampered_proof["pi_a"][0]) + 1)
    tampered_proof_path = private_dir / "tampered_proof_point.json"
    _write_json(tampered_proof_path, tampered_proof)
    result, response = _verify_public_file(
        vk_path=paths["vk"], proof_path=tampered_proof_path, public_path=base_public_path
    )
    observed = bool(response.get("ok") and response.get("verified"))
    if observed:
        proof_tamper_passed = False
    row = _base_row(
        run_id=run_id,
        config=config,
        environment=environment,
        metadata=metadata,
        phase="negative",
        operation="verify_tampered_proof",
        iteration=0,
        case_id="tampered_proof_point",
        case_description="valid proof with one G1 point coordinate incremented",
        notes="expected rejection; " + ("rejected" if not observed else "ACCEPTED"),
    )
    rows.append(
        _finish(
            row,
            duration_ms=result.duration_ms,
            valid=observed,
            peak_rss_mb=result.peak_rss_mb,
            failure_stage="" if not observed else "SECURITY_FAILURE",
            proof_bytes=tampered_proof_path.stat().st_size,
            proof_sha256=sha256_file(tampered_proof_path),
            public_signals_sha256=sha256_file(base_public_path),
        )
    )

    # Wrong-setup control: a proof must not verify under another setup's vk.
    wrong_vk = Path(str(metadata.get("wrong_vk", "")))
    if not wrong_vk.is_absolute():
        wrong_vk = REPO_ROOT / wrong_vk
    if wrong_vk.is_file():
        result, response = _verify_public_file(
            vk_path=wrong_vk, proof_path=proof_path, public_path=base_public_path
        )
        observed = bool(response.get("ok") and response.get("verified"))
        if observed:
            wrong_setup_passed = False
        row = _base_row(
            run_id=run_id,
            config=config,
            environment=environment,
            metadata=metadata,
            phase="negative",
            operation="verify_wrong_setup",
            iteration=0,
            case_id="wrong_setup_vk",
            case_description="proof from the measured setup checked with a different setup's vk",
            notes="expected rejection; " + ("rejected" if not observed else "ACCEPTED"),
        )
        rows.append(
            _finish(
                row,
                duration_ms=result.duration_ms,
                valid=observed,
                peak_rss_mb=result.peak_rss_mb,
                failure_stage="" if not observed else "SECURITY_FAILURE",
                proof_bytes=proof_path.stat().st_size,
                proof_sha256=sha256_file(proof_path),
                public_signals_sha256=sha256_file(base_public_path),
            )
        )
    else:
        wrong_setup_passed = False

    return {
        "control_passed": control_ok,
        "public_tamper_passed": public_tamper_passed,
        "proof_tamper_passed": proof_tamper_passed,
        "wrong_setup_passed": wrong_setup_passed,
        "all_passed": bool(
            control_ok
            and public_tamper_passed
            and proof_tamper_passed
            and wrong_setup_passed
        ),
    }


def export_proof_evidence(
    *,
    repo_root: Path,
    config: dict[str, Any],
    valid_cases: Sequence[VectorCase],
    private_dir: Path,
    proof_dir: Path,
) -> Path:
    """Copy public proof evidence into ``results/raw/E7_proofs``.

    Only Groth16 proofs and public signal vectors are exported. Witnesses,
    device secrets and the proving key stay under the ignored
    ``artifacts/e7`` tree.
    """
    evidence_dir = ensure_directory(
        repo_root / config["paths"]["results_raw"] / "E7_proofs"
    )
    for case in valid_cases:
        sources = (
            (f"{case.case_id}.proof.json", proof_dir / f"{case.case_id}.proof.json"),
            (f"{case.case_id}.public.json", proof_dir / f"{case.case_id}.public.json"),
        )
        for name, source in sources:
            if source.is_file():
                shutil.copyfile(source, evidence_dir / name)
    tampered_proof = private_dir / "tampered_proof_point.json"
    if tampered_proof.is_file():
        shutil.copyfile(
            tampered_proof, evidence_dir / "tampered_proof_point.proof.json"
        )
    tampered_public = private_dir / "tampered_public_nonce.public.json"
    if tampered_public.is_file():
        shutil.copyfile(
            tampered_public, evidence_dir / "tampered_public_nonce.public.json"
        )
    return evidence_dir


# ---------------------------------------------------------------------------
# Manifest and main entry point
# ---------------------------------------------------------------------------


def write_manifest(manifest: dict[str, Any]) -> tuple[Path, Path]:
    """Write a run-specific manifest and a latest-run copy."""
    manifest_dir = ensure_directory(REPO_ROOT / "results" / "raw" / "manifests")
    run_path = manifest_dir / f"E7_run_{manifest['run_id']}.json"
    run_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    latest_path = REPO_ROOT / "results" / "raw" / "E7_run_manifest.json"
    latest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return run_path, latest_path


def run_e7(
    config_path: Path = DEFAULT_CONFIG,
    *,
    skip_setup: bool = False,
    witness_iterations: int | None = None,
    prove_iterations: int | None = None,
    verify_iterations: int | None = None,
    quick: bool = False,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Execute E7 and write raw measurements, a manifest and the report."""
    config_path = Path(config_path).resolve()
    config = load_config(config_path)
    experiment = config["experiment"]
    if quick:
        witness_iterations = 2 if witness_iterations is None else witness_iterations
        prove_iterations = 1 if prove_iterations is None else prove_iterations
        verify_iterations = 5 if verify_iterations is None else verify_iterations
    witness_iterations = int(
        witness_iterations if witness_iterations is not None else experiment["witness_iterations"]
    )
    prove_iterations = int(
        prove_iterations if prove_iterations is not None else experiment["prove_iterations"]
    )
    verify_iterations = int(
        verify_iterations if verify_iterations is not None else experiment["verify_iterations"]
    )
    if min(witness_iterations, prove_iterations, verify_iterations) < 1:
        raise ValueError("iteration counts must be at least 1")
    # Apply overrides to the working copy only; the frozen config is not edited.
    experiment = dict(experiment)
    experiment["witness_iterations"] = witness_iterations
    experiment["prove_iterations"] = prove_iterations
    experiment["verify_iterations"] = verify_iterations
    config = dict(config)
    config["experiment"] = experiment

    run_start = datetime.now(timezone.utc)
    run_id = make_run_id(run_start)
    environment = collect_environment()
    tool_versions = _tool_versions()
    metadata: dict[str, Any] = {
        "circom_version": tool_versions["circom"],
        "snarkjs_version": tool_versions["snarkjs"],
        "node_version": tool_versions["node"],
    }

    raw_path = repo_root / config["paths"]["results_raw"] / "E7_zkp.csv"
    ensure_directory(raw_path.parent)
    rows: list[dict[str, Any]] = []
    status = "COMPLETED"
    benchmark_failures = 0
    valid_proofs_expected = 0
    valid_proofs_verified = 0
    invalid_witnesses_expected = 0
    invalid_witnesses_rejected = 0
    tamper_results: dict[str, bool] = {
        "control_passed": False,
        "public_tamper_passed": False,
        "proof_tamper_passed": False,
        "wrong_setup_passed": False,
        "all_passed": False,
    }

    try:
        metadata = compile_circuit(
            config=config,
            run_id=run_id,
            environment=environment,
            metadata=metadata,
            rows=rows,
        )
        append_csv(raw_path, rows)
        rows = []

        verify_bch_parameters(
            config=config,
            run_id=run_id,
            environment=environment,
            metadata=metadata,
            rows=rows,
        )
        append_csv(raw_path, rows)
        rows = []

        if skip_setup:
            metadata.update(read_existing_setup(config))
        else:
            metadata.update(
                run_setup(
                    config=config,
                    run_id=run_id,
                    environment=environment,
                    metadata=metadata,
                    rows=rows,
                )
            )
        append_csv(raw_path, rows)
        rows = []

        cases = generate_vectors(seed=int(experiment["random_seed"]))
        private_dir = ensure_directory(repo_root / "artifacts" / "e7" / "private")
        witness_dir = ensure_directory(repo_root / "artifacts" / "e7" / "witness")
        proof_dir = ensure_directory(repo_root / "artifacts" / "e7" / "proofs")

        valid_cases = [case for case in cases if case.expected_valid]
        invalid_cases = [case for case in cases if not case.expected_valid]
        base_case = valid_cases[0]
        base_proof: tuple[Path, Path] | None = None

        for case in valid_cases:
            valid_proofs_expected += 1
            witness_path = run_witness_benchmark(
                case=case,
                config=config,
                run_id=run_id,
                environment=environment,
                metadata=metadata,
                private_dir=private_dir,
                witness_dir=witness_dir,
                rows=rows,
            )
            append_csv(raw_path, rows)
            rows = []
            if witness_path is None:
                benchmark_failures += 1
                continue
            proof = run_prove_benchmark(
                case=case,
                witness_path=witness_path,
                config=config,
                run_id=run_id,
                environment=environment,
                metadata=metadata,
                proof_dir=proof_dir,
                rows=rows,
            )
            append_csv(raw_path, rows)
            rows = []
            if proof is None:
                benchmark_failures += 1
                continue
            if case.case_id == base_case.case_id:
                base_proof = proof
            verified = run_verify_benchmark(
                case=case,
                proof_path=proof[0],
                public_path=proof[1],
                config=config,
                run_id=run_id,
                environment=environment,
                metadata=metadata,
                rows=rows,
            )
            append_csv(raw_path, rows)
            rows = []
            if not verified:
                benchmark_failures += 1
            else:
                valid_proofs_verified += 1

        for case in invalid_cases:
            invalid_witnesses_expected += 1
            rejected = run_negative_witness(
                case=case,
                config=config,
                run_id=run_id,
                environment=environment,
                metadata=metadata,
                private_dir=private_dir,
                witness_dir=witness_dir,
                rows=rows,
            )
            append_csv(raw_path, rows)
            rows = []
            if rejected:
                invalid_witnesses_rejected += 1

        if base_proof is not None:
            tamper_results = run_tamper_cases(
                base_case=base_case,
                proof_path=base_proof[0],
                config=config,
                run_id=run_id,
                environment=environment,
                metadata=metadata,
                private_dir=private_dir,
                rows=rows,
            )
            append_csv(raw_path, rows)
            rows = []

        evidence_dir = export_proof_evidence(
            repo_root=repo_root,
            config=config,
            valid_cases=valid_cases,
            private_dir=private_dir,
            proof_dir=proof_dir,
        )
        metadata["proof_evidence"] = str(evidence_dir.relative_to(repo_root))
    except Exception:
        status = "FAILED"
        if rows:
            append_csv(raw_path, rows)
            rows = []
        raise

    security_checks = {
        "all_valid_vectors_verified": (
            valid_proofs_expected > 0
            and valid_proofs_verified == valid_proofs_expected
        ),
        "invalid_witnesses_rejected": (
            invalid_witnesses_expected > 0
            and invalid_witnesses_rejected == invalid_witnesses_expected
        ),
        "verification_control_passed": bool(tamper_results["control_passed"]),
        "tampered_public_inputs_rejected": bool(
            tamper_results["public_tamper_passed"]
        ),
        "tampered_proof_rejected": bool(tamper_results["proof_tamper_passed"]),
        "wrong_setup_rejected": bool(tamper_results["wrong_setup_passed"]),
    }
    security_passed = all(security_checks.values())
    if not security_passed:
        status = "SECURITY_CHECK_FAILED"
    elif benchmark_failures:
        status = "COMPLETED_WITH_FAILURES"

    finished_at = datetime.now(timezone.utc)
    manifest = {
        "schema_version": "1.0",
        "experiment_id": EXPERIMENT_ID,
        "run_id": run_id,
        "status": status,
        "started_at_utc": run_start.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "finished_at_utc": finished_at.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "duration_seconds": round((finished_at - run_start).total_seconds(), 3),
        "config_path": _relative(config_path, repo_root),
        "config_sha256": sha256_file(config_path),
        "config_snapshot": config,
        "command": sys.argv,
        "timer": TIMER_NAME,
        "iterations": {
            "witness": witness_iterations,
            "prove": prove_iterations,
            "verify": verify_iterations,
        },
        "environment": environment,
        "tool_versions": tool_versions,
        "circuit": {
            key: metadata.get(key)
            for key in (
                "curve",
                "constraints",
                "wires",
                "public_inputs",
                "private_inputs",
                "labels",
                "outputs",
                "circuit_source",
                "circuit_sha256",
                "circuit_bytes",
                "r1cs_sha256",
                "r1cs_bytes",
                "wasm_sha256",
                "wasm_bytes",
            )
        },
        "bch": {
            **BCH_63_18_21.describe(),
            "verification": metadata.get("bch_verification", {}),
        },
        "commitment": config["commitment"],
        "setup": {
            key: metadata.get(key)
            for key in (
                "setup_mode",
                "setup_contribution_name",
                "setup_contribution_hash",
                "ptau_power",
                "ptau_provenance",
                "ptau_sha256",
                "ptau_bytes",
                "zkey_sha256",
                "zkey_bytes",
                "zkey_initial_sha256",
                "zkey_initial_bytes",
                "vk_sha256",
                "vk_bytes",
                "wrong_zkey_sha256",
                "wrong_vk_sha256",
                "wrong_vk_bytes",
                "wrong_vk",
            )
        },
        "vectors": [_vector_record(case) for case in cases],
        "security_checks": security_checks,
        "counts": {
            "valid_proofs_expected": valid_proofs_expected,
            "valid_proofs_verified": valid_proofs_verified,
            "invalid_witnesses_expected": invalid_witnesses_expected,
            "invalid_witnesses_rejected": invalid_witnesses_rejected,
        },
        "benchmark_failure_count": benchmark_failures,
        "outputs": {
            "raw": _relative(raw_path, repo_root),
            "verification_key": _relative(_circuit_paths(config)["vk"], repo_root),
            "verification_key_wrong": metadata.get("wrong_vk", ""),
        },
        "code_sha256": {
            "e7.py": sha256_file(Path(__file__)),
            "e7_vectors.py": sha256_file(
                REPO_ROOT / "src" / "qpriv_zta" / "experiments" / "e7_vectors.py"
            ),
            "bch.py": sha256_file(REPO_ROOT / "src" / "qpriv_zta" / "crypto" / "bch.py"),
            "commitment.py": sha256_file(
                REPO_ROOT / "src" / "qpriv_zta" / "crypto" / "commitment.py"
            ),
            "poseidon.py": sha256_file(
                REPO_ROOT / "src" / "qpriv_zta" / "crypto" / "poseidon.py"
            ),
            "generator": sha256_file(REPO_ROOT / "scripts" / "generate_e7_circuit.py"),
            "node_bridge": sha256_file(NODE_BRIDGE),
        },
        "notes": (
            "Synthetic deterministic vectors only; no biometric, device-secret "
            "or private-witness values are recorded in the CSV or manifest. "
            "Groth16 is classical and the setup is a single-machine research "
            "setup, not a production ceremony. The circuit verifies the "
            "code-offset relation and does not execute the BCH decoder."
        ),
    }
    run_manifest_path, latest_manifest_path = write_manifest(manifest)

    from qpriv_zta.experiments import e7_analysis

    analysis = e7_analysis.analyze_run(
        raw_path=raw_path,
        manifest_path=run_manifest_path,
        processed_dir=repo_root / config["paths"]["results_processed"],
        figures_dir=repo_root / config["paths"]["figures"],
        report_path=repo_root / config["paths"]["report"],
        run_id=run_id,
    )
    return {
        "run_id": run_id,
        "status": status,
        "manifest_path": run_manifest_path,
        "latest_manifest_path": latest_manifest_path,
        "analysis": analysis,
        "iterations": {
            "witness": witness_iterations,
            "prove": prove_iterations,
            "verify": verify_iterations,
        },
    }
