"""Code-offset reconstruction and exact-codeword verification for E2."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np

from ..preprocessing import hamming_distance
from .bch_encoder import BCHCode
from .helper_data import HelperRecord


@dataclass
class ReconstructionBatch:
    """Per-attempt outcomes for one user, code and split.

    ``decoded`` is kept in volatile memory only so the caller can verify the
    exact codeword.  It must never be written to a CSV, JSON file or log.
    """

    success: np.ndarray
    errors: np.ndarray
    status: np.ndarray
    hamming: np.ndarray
    decoded: np.ndarray

    @property
    def n_attempts(self) -> int:
        return int(self.success.size)

    @property
    def n_success(self) -> int:
        return int(self.success.sum())

    @property
    def n_decoder_failures(self) -> int:
        return int((self.errors < 0).sum())

    @property
    def n_miscorrections(self) -> int:
        return int(((self.errors >= 0) & ~self.success).sum())

    def summary(self) -> dict[str, Any]:
        return {
            "n_attempts": self.n_attempts,
            "n_success": self.n_success,
            "success_rate": (
                float(self.n_success / self.n_attempts)
                if self.n_attempts
                else float("nan")
            ),
            "n_decoder_failures": self.n_decoder_failures,
            "n_miscorrections": self.n_miscorrections,
            "hamming_mean": float(np.mean(self.hamming)),
            "hamming_median": float(np.median(self.hamming)),
            "hamming_std": float(np.std(self.hamming, ddof=1)),
        }


def reconstruct_batch(
    code: BCHCode,
    helper: HelperRecord,
    bits: np.ndarray,
    template: np.ndarray,
    secret_codeword: np.ndarray,
) -> ReconstructionBatch:
    """Reconstruct the enrolled codeword from fresh bits.

    Success requires the decoder output to equal ``secret_codeword`` exactly.
    A decoder return status of 0 or a non-negative corrected-error count is
    *not* sufficient, because a decoder can return a different valid codeword
    after too many errors.
    """
    fresh = np.asarray(bits, dtype=np.uint8)
    if fresh.ndim == 1:
        fresh = fresh.reshape(1, -1)
    if fresh.shape[1] != code.n:
        raise ValueError(f"Expected {code.n} fresh bits, got {fresh.shape[1]}")
    if helper.parity_bits.size != code.n:
        raise ValueError("Helper data length does not match the code length")
    if helper.bch_name != code.config.name:
        raise ValueError(
            f"Helper data is for {helper.bch_name}, not {code.config.name}"
        )

    secret = np.asarray(secret_codeword, dtype=np.uint8).reshape(-1)
    if secret.size != code.n:
        raise ValueError("Secret codeword length does not match the code length")
    if not np.isin(secret, (0, 1)).all():
        raise ValueError("Secret codeword must be binary")

    z = np.bitwise_xor(fresh, helper.parity_bits.reshape(1, -1))
    decoded, errors = code.decode_batch(z)
    success = np.all(decoded == secret.reshape(1, -1), axis=1)
    status = np.where(errors < 0, "uncorrectable", "corrected")
    hamming = hamming_distance(fresh, template)
    return ReconstructionBatch(
        success=np.asarray(success, dtype=bool),
        errors=np.asarray(errors, dtype=np.int16),
        status=np.asarray(status, dtype=object),
        hamming=np.asarray(hamming, dtype=np.int16),
        decoded=decoded,
    )


__all__ = ["ReconstructionBatch", "reconstruct_batch"]
