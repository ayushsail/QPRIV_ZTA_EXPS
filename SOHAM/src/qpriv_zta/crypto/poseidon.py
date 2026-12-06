"""Poseidon bridge for E7 test-vector generation.

The circuit uses Circomlib's Poseidon implementation on BN254.  Test vectors
must use exactly the same parameters, so Python delegates the hash to the
installed ``circomlibjs`` package rather than maintaining a second, potentially
divergent Poseidon implementation.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from qpriv_zta.paths import REPO_ROOT

FIELD_MODULUS = (
    21888242871839275222246405745257275088548364400416034343698204186575808495617
)
_POSEIDON_SCRIPT = REPO_ROOT / "scripts" / "e7_poseidon.js"


def _normalise_inputs(inputs: Iterable[int]) -> list[str]:
    """Validate inputs and return decimal strings.

    The Node bridge receives JSON.  Sending field elements as JSON numbers
    would round them to IEEE-754 doubles (53-bit mantissa) before BigInt
    conversion, silently changing values above 2^53.  Decimal strings are
    exact and are converted with ``BigInt`` on the JavaScript side.
    """
    values = [int(value) for value in inputs]
    if not values:
        raise ValueError("Poseidon requires at least one input")
    for value in values:
        if value < 0 or value >= FIELD_MODULUS:
            raise ValueError(f"Poseidon input is outside the BN254 scalar field: {value}")
    return [str(value) for value in values]


def poseidon_batch(requests: Mapping[str, Sequence[int]]) -> dict[str, int]:
    """Compute several Poseidon hashes in one Node process.

    ``requests`` maps a caller-chosen label to the input vector.  The return
    value maps the same label to the field element as an integer.
    """
    if not requests:
        return {}
    if not _POSEIDON_SCRIPT.exists():
        raise FileNotFoundError(f"Poseidon bridge not found: {_POSEIDON_SCRIPT}")
    payload = {
        "requests": [
            {"id": str(label), "inputs": _normalise_inputs(inputs)}
            for label, inputs in requests.items()
        ]
    }
    completed = subprocess.run(
        ["node", str(_POSEIDON_SCRIPT)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        cwd=str(REPO_ROOT),
        timeout=120,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "Poseidon bridge failed with exit code "
            f"{completed.returncode}: {completed.stderr.strip()}"
        )
    try:
        response = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Poseidon bridge returned invalid JSON: {completed.stdout!r}"
        ) from exc
    results = response.get("results")
    if not isinstance(results, dict):
        raise RuntimeError("Poseidon bridge response is missing a results object")
    parsed: dict[str, int] = {}
    for label in requests:
        if label not in results:
            raise RuntimeError(f"Poseidon bridge did not return label {label!r}")
        value = int(results[label])
        if value < 0 or value >= FIELD_MODULUS:
            raise RuntimeError(f"Poseidon output for {label!r} is outside BN254")
        parsed[label] = value
    return parsed


def poseidon(inputs: Sequence[int]) -> int:
    """Compute one Circomlib-compatible Poseidon hash."""
    return poseidon_batch({"hash": inputs})["hash"]


def pack_bits(bits: Sequence[int]) -> int:
    """Pack bits with ``bits[0]`` in the least-significant position.

    This is the encoding used by the E7 circuit: ``sum(bits[i] * 2^i)``.
    """
    value = 0
    for index, bit in enumerate(bits):
        if int(bit) not in (0, 1):
            raise ValueError("pack_bits accepts only 0 and 1")
        value |= int(bit) << index
    return value


def unpack_bits(value: int, length: int) -> list[int]:
    """Unpack a fixed-length bit sequence, least-significant bit first."""
    if value < 0 or value >= (1 << length):
        raise ValueError(f"value does not fit in {length} bits")
    return [(value >> index) & 1 for index in range(length)]


def split_256(value: int) -> tuple[int, int]:
    """Split a 256-bit integer into two 128-bit limbs, high limb first."""
    if value < 0 or value >= (1 << 256):
        raise ValueError("value does not fit in 256 bits")
    return value >> 128, value & ((1 << 128) - 1)


def join_256(high: int, low: int) -> int:
    """Join two 128-bit limbs into a 256-bit integer."""
    if not (0 <= high < (1 << 128)) or not (0 <= low < (1 << 128)):
        raise ValueError("both limbs must be 128-bit unsigned integers")
    return (high << 128) | low
