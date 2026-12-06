"""BCH(31, k) code construction and bounded-distance decoding for E2.

The code parameters, generator polynomial, generator matrix and parity-check
matrix come from the installed ``galois`` library.  Decoding uses an in-repo
syndrome lookup table, which is mathematically equivalent to bounded-distance
BCH decoding for the guaranteed correction radius ``t`` and is fast enough to
evaluate every validation/test attempt.  The decoder is cross-checked against
``galois`` in ``tests/test_e2_bch.py``.

``n = 31`` is supported natively by ``galois`` (primitive binary BCH over
GF(2^5)); no padding, truncation or bit-string remapping is used.
"""

from __future__ import annotations

import itertools
import time
from dataclasses import dataclass, field
from typing import Any, Iterable

import numpy as np

try:  # pragma: no cover - import guard is exercised by the experiment
    import galois
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "E2 requires the 'galois' package for BCH code construction. "
        "Install it with: python -m pip install galois"
    ) from exc


@dataclass(frozen=True)
class BCHConfig:
    """One primitive binary BCH configuration with length n = 31."""

    name: str
    k: int
    n: int = 31


DEFAULT_BCH_CONFIGS: tuple[BCHConfig, ...] = (
    BCHConfig("BCH_31_26_t1", 26),
    BCHConfig("BCH_31_21_t2", 21),
    BCHConfig("BCH_31_16_t3", 16),
    BCHConfig("BCH_31_11_t5", 11),
    BCHConfig("BCH_31_6_t7", 6),
    BCHConfig("BCH_31_1_t15", 1),
)


class BCHCode:
    """A BCH(31, k) code with a fast syndrome-table decoder."""

    def __init__(self, config: BCHConfig) -> None:
        if int(config.n) != 31:
            raise ValueError("This experiment is fixed to n = 31")
        self.config = config
        self.n = int(config.n)
        self.k = int(config.k)
        self.code = galois.BCH(self.n, self.k)
        self.d = int(self.code.d)
        self.t = int(self.code.t)
        self.generator_poly = str(self.code.generator_poly)
        self.H = np.asarray(self.code.H, dtype=np.uint8)
        self.G = np.asarray(self.code.G, dtype=np.uint8)
        self._r = self.n - self.k

        # Column j of H, packed into an integer with row i in bit i.
        self._columns: list[int] = []
        for j in range(self.n):
            value = 0
            for i in range(self._r):
                if int(self.H[i, j]):
                    value |= 1 << i
            self._columns.append(value)

        # Byte lookup tables: syndrome contribution of the 8 bits in each byte.
        self._byte_tables = np.zeros((4, 256), dtype=np.uint32)
        for byte_index in range(4):
            for byte_value in range(256):
                syndrome = 0
                for bit_index in range(8):
                    position = byte_index * 8 + bit_index
                    if position < self.n and ((byte_value >> bit_index) & 1):
                        syndrome ^= self._columns[position]
                self._byte_tables[byte_index, byte_value] = syndrome

        self._lookup_seconds = 0.0
        self._lookup_patterns = 0
        self._syn_sorted: np.ndarray | None = None
        self._patterns: np.ndarray | None = None
        self._weights: np.ndarray | None = None
        if self.k != 1:
            self._build_lookup()

    # ------------------------------------------------------------------ code
    def encode(self, message: np.ndarray | list) -> np.ndarray:
        """Encode a k-bit message (or an (N, k) batch) to a codeword."""
        message_array = np.asarray(message, dtype=np.uint8)
        if message_array.shape[-1] != self.k:
            raise ValueError(f"Message must have {self.k} bits")
        if not np.isin(message_array, (0, 1)).all():
            raise ValueError("Message must be binary")
        return np.asarray(self.code.encode(message_array), dtype=np.uint8)

    def is_codeword(self, codeword: np.ndarray) -> bool:
        """Return True when ``H * c = 0`` over GF(2)."""
        cw = np.asarray(codeword, dtype=np.uint8).reshape(1, -1)
        if cw.shape[1] != self.n:
            raise ValueError(f"Codeword must have length {self.n}")
        return bool(np.all((self.H @ cw.T) % 2 == 0))

    def _pack_bits(self, bits: np.ndarray) -> np.ndarray:
        bits = np.asarray(bits, dtype=np.uint8)
        if bits.ndim == 1:
            bits = bits.reshape(1, -1)
        if bits.shape[1] != self.n:
            raise ValueError(f"Expected {self.n} bits, got {bits.shape[1]}")
        if not np.isin(bits, (0, 1)).all():
            raise ValueError("Bits must be binary")
        return bits, np.packbits(bits, axis=1, bitorder="little")

    def syndromes(self, bits: np.ndarray) -> np.ndarray:
        """Compute the (n-k)-bit syndrome of each row as an integer."""
        bits, packed = self._pack_bits(bits)
        if self._r == 0:
            return np.zeros(bits.shape[0], dtype=np.uint32)
        return (
            self._byte_tables[0, packed[:, 0]]
            ^ self._byte_tables[1, packed[:, 1]]
            ^ self._byte_tables[2, packed[:, 2]]
            ^ self._byte_tables[3, packed[:, 3]]
        )

    # --------------------------------------------------------------- decoding
    def _build_lookup(self) -> None:
        """Enumerate every error pattern of weight <= t and index it by syndrome.

        BCH codes with minimum distance ``d >= 2t+1`` have distinct syndromes
        for error patterns of weight <= t, so the table is unambiguous.
        """
        started = time.perf_counter()
        syndromes: list[int] = []
        patterns: list[int] = []
        weights: list[int] = []
        bit_values = [1 << j for j in range(self.n)]

        for weight in range(self.t + 1):
            for positions in itertools.combinations(range(self.n), weight):
                pattern = 0
                syndrome = 0
                for position in positions:
                    pattern |= bit_values[position]
                    syndrome ^= self._columns[position]
                syndromes.append(syndrome)
                patterns.append(pattern)
                weights.append(weight)

        syn_array = np.asarray(syndromes, dtype=np.uint32)
        pattern_array = np.asarray(patterns, dtype=np.uint32)
        weight_array = np.asarray(weights, dtype=np.int16)
        order = np.argsort(syn_array, kind="mergesort")
        self._syn_sorted = syn_array[order]
        self._patterns = pattern_array[order]
        self._weights = weight_array[order]
        if np.unique(self._syn_sorted).size != self._syn_sorted.size:
            raise RuntimeError(
                f"Syndrome collision in BCH(31,{self.k}) lookup table"
            )
        self._lookup_patterns = int(self._syn_sorted.size)
        self._lookup_seconds = time.perf_counter() - started

    def decode_batch(
        self, received: np.ndarray
    ) -> tuple[np.ndarray, np.ndarray]:
        """Decode rows of n bits.

        Returns
        -------
        decoded:
            (N, n) uint8 array.  Rows whose syndrome is outside the lookup
            table are returned unchanged and flagged with ``errors == -1``.
        errors:
            (N,) int16 array with the number of corrected bits, or -1 when the
            received word is outside the guaranteed correction radius and its
            syndrome does not match any correctable pattern.
        """
        bits, packed = self._pack_bits(received)
        n_rows = bits.shape[0]
        decoded = bits.copy()
        errors = np.full(n_rows, -1, dtype=np.int16)

        if self.k == 1:
            # The [31,1,31] code has two codewords: all-zero and all-one.
            # Nearest-codeword decoding is a majority vote, guaranteed to
            # correct up to 15 errors.
            ones = bits.sum(axis=1)
            decoded = np.where(ones[:, None] >= 16, 1, 0).astype(np.uint8)
            decoded = np.repeat(decoded, self.n, axis=1)
            errors = np.minimum(ones, self.n - ones).astype(np.int16)
            return decoded, errors

        assert self._syn_sorted is not None
        assert self._patterns is not None
        assert self._weights is not None

        syndromes = (
            self._byte_tables[0, packed[:, 0]]
            ^ self._byte_tables[1, packed[:, 1]]
            ^ self._byte_tables[2, packed[:, 2]]
            ^ self._byte_tables[3, packed[:, 3]]
        )
        indices = np.searchsorted(self._syn_sorted, syndromes)
        clipped = np.clip(indices, 0, self._syn_sorted.size - 1)
        found = self._syn_sorted[clipped] == syndromes
        if found.any():
            matched_patterns = self._patterns[clipped[found]]
            errors[found] = self._weights[clipped[found]]
            # Unpack the 31-bit error pattern into bits without relying on
            # machine endianness.
            shifts = np.arange(self.n, dtype=np.uint32)
            error_bits = (
                (matched_patterns[:, None] >> shifts[None, :]) & 1
            ).astype(np.uint8)
            decoded[found] = bits[found] ^ error_bits
        return decoded, errors

    def decode_one(self, received: np.ndarray) -> tuple[np.ndarray, int]:
        decoded, errors = self.decode_batch(
            np.asarray(received, dtype=np.uint8).reshape(1, -1)
        )
        return decoded[0], int(errors[0])

    # -------------------------------------------------------------- metadata
    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.config.name,
            "n": self.n,
            "k": self.k,
            "d": self.d,
            "t": self.t,
            "code_family": "primitive binary narrow-sense BCH over GF(2^5)",
            "library": "galois",
            "library_version": getattr(galois, "__version__", "unknown"),
            "generator_polynomial": self.generator_poly,
            "parity_check_matrix": self.H.astype(int).tolist(),
            "generator_matrix": self.G.astype(int).tolist(),
            "decoder": (
                "in-repo syndrome-table bounded-distance decoder; "
                "cross-checked against galois"
            ),
            "lookup_patterns": self._lookup_patterns,
            "lookup_build_seconds": float(self._lookup_seconds),
        }


def build_codes(
    configs: Iterable[BCHConfig] = DEFAULT_BCH_CONFIGS,
) -> dict[str, BCHCode]:
    """Build every requested code and key it by its stable name."""
    codes: dict[str, BCHCode] = {}
    for config in configs:
        if config.name in codes:
            raise ValueError(f"Duplicate BCH configuration name: {config.name}")
        codes[config.name] = BCHCode(config)
    return codes
