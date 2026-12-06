"""Tests for the frozen E7 circuit source and its R1CS metadata."""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from qpriv_zta.experiments.e7_analysis import _circuit_has_no_decoder
from qpriv_zta.paths import REPO_ROOT

CIRCOM_BIN = REPO_ROOT / "tools" / "bin" / "circom.exe"
SNARKJS_CLI = REPO_ROOT / "circuits" / "node_modules" / "snarkjs" / "build" / "cli.cjs"
CIRCUIT_SOURCE = REPO_ROOT / "circuits" / "qpriv_auth.circom"
PUBLIC_SIGNALS = [
    "commitment",
    "helper_hash",
    "nonce",
    "session_id",
    "resource_id",
    "transcript_hi",
    "transcript_lo",
    "protocol_tag",
    "context_tag",
]


def _load_generator():
    path = REPO_ROOT / "scripts" / "generate_e7_circuit.py"
    spec = importlib.util.spec_from_file_location("generate_e7_circuit", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_committed_source_matches_generator() -> None:
    generator = _load_generator()
    generated = generator.generate_source()
    committed = CIRCUIT_SOURCE.read_text(encoding="utf-8")
    assert committed == generated
    assert len(committed.encode("utf-8")) == CIRCUIT_SOURCE.stat().st_size


def test_public_signal_declaration_order() -> None:
    text = CIRCUIT_SOURCE.read_text(encoding="utf-8")
    declaration = "component main {public [" + ", ".join(PUBLIC_SIGNALS) + "]} = QPrivAuth();"
    assert declaration in text
    for name in PUBLIC_SIGNALS:
        assert f"signal input {name};" in text
    assert "signal input w_prime[63];" in text
    assert "signal input helper_data[63];" in text
    assert "signal input codeword[63];" in text
    assert "signal input secret_hi;" in text
    assert "signal input secret_lo;" in text


def test_circuit_contains_no_decoder_logic() -> None:
    assert _circuit_has_no_decoder(CIRCUIT_SOURCE)
    # The header documents that decoding happens on the client.
    assert "does NOT run a BCH decoder" in CIRCUIT_SOURCE.read_text(encoding="utf-8")


@pytest.mark.skipif(
    not CIRCOM_BIN.exists() or not SNARKJS_CLI.exists(),
    reason="local Circom/snarkjs toolchain is not installed",
)
def test_circuit_compiles_to_expected_r1cs(tmp_path: Path) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not available")
    compile_result = subprocess.run(
        [
            str(CIRCOM_BIN),
            str(CIRCUIT_SOURCE),
            "--r1cs",
            "--wasm",
            "-l",
            str(REPO_ROOT / "circuits" / "node_modules"),
            "-o",
            str(tmp_path),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert compile_result.returncode == 0, compile_result.stderr
    r1cs = tmp_path / "qpriv_auth.r1cs"
    assert r1cs.exists()
    info = subprocess.run(
        [node, str(SNARKJS_CLI), "r1cs", "info", str(r1cs)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert info.returncode == 0, info.stderr
    output = info.stdout + info.stderr
    constraints = int(re.search(r"# of Constraints:\s*(\d+)", output).group(1))
    wires = int(re.search(r"# of Wires:\s*(\d+)", output).group(1))
    public_inputs = int(re.search(r"# of Public Inputs:\s*(\d+)", output).group(1))
    private_inputs = int(re.search(r"# of Private Inputs:\s*(\d+)", output).group(1))
    assert constraints == 4235
    assert wires == 4189
    assert public_inputs == 9
    assert private_inputs == 191
