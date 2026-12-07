"""Code-offset helper data for E2.

The helper record contains only the public parity/offset string ``P = w XOR c``.
The enrolled codeword ``c`` is *not* part of the record; it is kept in a
separate in-memory dictionary used only for the exact-match evaluation and is
never written to a result file or log.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np


def _binary_vector(values: np.ndarray, name: str) -> np.ndarray:
    array = np.asarray(values, dtype=np.uint8).reshape(-1)
    if array.size == 0:
        raise ValueError(f"{name} must not be empty")
    if not np.isin(array, (0, 1)).all():
        raise ValueError(f"{name} must contain only 0/1 values")
    return array


@dataclass(frozen=True)
class HelperRecord:
    """Public helper data; deliberately contains no codeword field."""

    user_id: str
    bch_name: str
    quantizer_name: str
    parity_bits: np.ndarray

    def __post_init__(self) -> None:
        if not self.user_id:
            raise ValueError("user_id must not be empty")
        if not self.bch_name:
            raise ValueError("bch_name must not be empty")
        if not self.quantizer_name:
            raise ValueError("quantizer_name must not be empty")
        parity = _binary_vector(self.parity_bits, "parity_bits")
        object.__setattr__(self, "parity_bits", parity.copy())

    @property
    def n_bits(self) -> int:
        return int(self.parity_bits.size)

    def to_public_dict(self) -> dict[str, Any]:
        """Metadata safe for logs/results (never includes the parity bits)."""
        return {
            "user_id_pseudonym": self.user_id,
            "bch_config": self.bch_name,
            "quantizer": self.quantizer_name,
            "n_bits": self.n_bits,
        }


def make_helper_record(
    template: np.ndarray,
    codeword: np.ndarray,
    *,
    user_id: str,
    bch_name: str,
    quantizer_name: str,
) -> HelperRecord:
    """Return ``P = w XOR c`` after shape/binary validation."""
    template_bits = _binary_vector(template, "template")
    codeword_bits = _binary_vector(codeword, "codeword")
    if template_bits.size != codeword_bits.size:
        raise ValueError(
            f"Template ({template_bits.size}) and codeword "
            f"({codeword_bits.size}) must have the same length"
        )
    parity = np.bitwise_xor(template_bits, codeword_bits)
    return HelperRecord(
        user_id=user_id,
        bch_name=bch_name,
        quantizer_name=quantizer_name,
        parity_bits=parity,
    )


__all__ = ["HelperRecord", "make_helper_record"]
