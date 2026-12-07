"""E1 quantization analysis (31-bit baseline for E2).

This module deliberately stops at the *quantized* representation: it does not
implement BCH/fuzzy reconstruction.  The purpose is to quantify how stable the
first-pass 31-bit median quantizer is before E2 adds error correction.

Frozen rules (see ``configs/config.yaml``):

1. Per-user, per-feature threshold = median of enrolment attempts only.
2. bit_j = 1 when feature_j >= threshold_j, otherwise 0.
3. Enrolled template = bitwise majority across enrolment attempts.
4. Majority ties are resolved to 1 (mean bit >= 0.5).
5. Validation and test attempts use the unchanged enrolment thresholds.
6. Similarity = 31 - Hamming(template, fresh_bits); acceptance is distance <=
   a validation-frozen Hamming threshold.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from .preprocessing import BitQuantizer, hamming_distance


@dataclass
class QuantizationResult:
    """Per-user quantizer artefacts and description."""

    quantizer: BitQuantizer
    hamming_threshold: float | None = None
    validation_eer: float | None = None

    @property
    def thresholds(self) -> np.ndarray:
        if self.quantizer.thresholds_ is None:
            raise RuntimeError("Quantizer was not fitted")
        return self.quantizer.thresholds_.copy()

    @property
    def template(self) -> np.ndarray:
        return self.quantizer.transform_template()

    def hamming(self, X: np.ndarray) -> np.ndarray:
        return self.quantizer.hamming(X)


def fit_quantizer(X_enrolment: np.ndarray, tie_value: int = 1) -> BitQuantizer:
    """Fit the frozen median quantizer on enrolment data only."""
    return BitQuantizer(majority_tie_value=tie_value).fit(X_enrolment)


def quantized_hamming(
    quantizer: BitQuantizer, X: np.ndarray
) -> np.ndarray:
    """Hamming distances for fresh attempts using unchanged thresholds."""
    return quantizer.hamming(X)


def template_stability(bits: np.ndarray, template: np.ndarray) -> dict[str, float]:
    """Summarise per-bit stability within the enrolment set.

    ``majority_fraction`` is the mean agreement of each enrolment bit with the
    majority template bit.  This is descriptive only and uses enrolment data.
    """
    bits = np.asarray(bits, dtype=np.uint8)
    template = np.asarray(template, dtype=np.uint8).reshape(-1)
    agreement = (bits == template).mean(axis=0)
    return {
        "mean_bit_agreement": float(agreement.mean()),
        "min_bit_agreement": float(agreement.min()),
        "unstable_bits_agreement_lt_0_8": int((agreement < 0.8).sum()),
    }


__all__ = [
    "QuantizationResult",
    "fit_quantizer",
    "quantized_hamming",
    "template_stability",
    "hamming_distance",
]
