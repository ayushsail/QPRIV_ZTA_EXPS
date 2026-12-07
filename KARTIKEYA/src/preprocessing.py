"""User-specific preprocessing fitted on enrolment attempts only.

Two building blocks are provided:

* :class:`Standardizer` — per-feature z-score scaling for the Euclidean and
  Manhattan baselines.
* :class:`BitQuantizer` — the frozen 31-bit representation used as the E2
  starting point (median threshold per feature, bitwise-majority template).

Neither object is ever fitted on validation or test attempts.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np


def _as_2d_float(values: np.ndarray | list, name: str = "X") -> np.ndarray:
    array = np.asarray(values, dtype=float)
    if array.ndim == 1:
        array = array.reshape(1, -1)
    if array.ndim != 2:
        raise ValueError(f"{name} must be a 2-D array, got shape {array.shape}")
    if array.shape[0] == 0:
        raise ValueError(f"{name} must contain at least one sample")
    if not np.isfinite(array).all():
        raise ValueError(f"{name} contains NaN or infinite values")
    return array


@dataclass
class Standardizer:
    """Per-feature standardisation with a floor for zero-variance features."""

    ddof: int = 1
    std_floor: float = 1e-12
    mean_: np.ndarray | None = field(default=None, init=False, repr=False)
    scale_: np.ndarray | None = field(default=None, init=False, repr=False)

    def fit(self, X: np.ndarray) -> "Standardizer":
        X = _as_2d_float(X)
        self.mean_ = X.mean(axis=0)
        scale = X.std(axis=0, ddof=self.ddof)
        scale = np.where(scale < self.std_floor, 1.0, scale)
        self.scale_ = scale
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        if self.mean_ is None or self.scale_ is None:
            raise RuntimeError("Standardizer must be fitted before transform()")
        X = _as_2d_float(X)
        if X.shape[1] != self.mean_.shape[0]:
            raise ValueError(
                f"Expected {self.mean_.shape[0]} features, got {X.shape[1]}"
            )
        return (X - self.mean_) / self.scale_

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        return self.fit(X).transform(X)


@dataclass
class BitQuantizer:
    """31-bit median quantizer with a bitwise-majority enrolment template.

    Bit rule (frozen):
        bit_j = 1 if feature_j >= threshold_j, else 0.
    Equality therefore maps to 1.

    Template rule (frozen):
        bit j of the template is 1 when the mean enrolment bit is >= 0.5.
        This breaks an exact majority tie (e.g. 75 zeros / 75 ones) towards 1.
    """

    majority_tie_value: int = 1
    thresholds_: np.ndarray | None = field(default=None, init=False, repr=False)
    template_: np.ndarray | None = field(default=None, init=False, repr=False)
    majority_fractions_: np.ndarray | None = field(
        default=None, init=False, repr=False
    )

    def __post_init__(self) -> None:
        if self.majority_tie_value not in (0, 1):
            raise ValueError("majority_tie_value must be 0 or 1")

    def fit(self, X_enrolment: np.ndarray) -> "BitQuantizer":
        X = _as_2d_float(X_enrolment, "X_enrolment")
        self.thresholds_ = np.median(X, axis=0)
        bits = self._bits(X)
        self.majority_fractions_ = bits.mean(axis=0)
        if self.majority_tie_value == 1:
            template = (self.majority_fractions_ >= 0.5).astype(np.uint8)
        else:
            template = (self.majority_fractions_ > 0.5).astype(np.uint8)
        self.template_ = template
        return self

    def _bits(self, X: np.ndarray) -> np.ndarray:
        if self.thresholds_ is None:
            raise RuntimeError("BitQuantizer must be fitted before use")
        X = _as_2d_float(X)
        if X.shape[1] != self.thresholds_.shape[0]:
            raise ValueError(
                f"Expected {self.thresholds_.shape[0]} features, got {X.shape[1]}"
            )
        return (X >= self.thresholds_).astype(np.uint8)

    def transform_bits(self, X: np.ndarray) -> np.ndarray:
        """Quantize fresh attempts with the unchanged enrolment thresholds."""
        return self._bits(X)

    def transform_template(self) -> np.ndarray:
        if self.template_ is None:
            raise RuntimeError("BitQuantizer must be fitted before use")
        return self.template_.copy()

    def hamming(self, X: np.ndarray) -> np.ndarray:
        """Hamming distance between each fresh attempt and the template."""
        return hamming_distance(self._bits(X), self.template_)


def hamming_distance(bits: np.ndarray, template: np.ndarray) -> np.ndarray:
    """Return per-row Hamming distances between bit rows and one template."""
    bits = np.asarray(bits, dtype=np.uint8)
    template = np.asarray(template, dtype=np.uint8).reshape(-1)
    if bits.ndim == 1:
        bits = bits.reshape(1, -1)
    if bits.shape[1] != template.shape[0]:
        raise ValueError(
            f"Bit width mismatch: {bits.shape[1]} vs template {template.shape[0]}"
        )
    return np.count_nonzero(bits != template, axis=1)


def majority_template(bits: np.ndarray, tie_value: int = 1) -> np.ndarray:
    """Independent helper implementing the frozen majority rule."""
    if tie_value not in (0, 1):
        raise ValueError("tie_value must be 0 or 1")
    bits = np.asarray(bits, dtype=np.uint8)
    if bits.ndim != 2:
        raise ValueError("bits must be a 2-D array")
    fractions = bits.mean(axis=0)
    if tie_value == 1:
        return (fractions >= 0.5).astype(np.uint8)
    return (fractions > 0.5).astype(np.uint8)
