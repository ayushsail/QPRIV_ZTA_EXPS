"""Behavioural bit quantizers used by E2.

E2 reuses the frozen E1 quantizer exactly:

* per-feature threshold = median of the user's enrolment attempts;
* bit = 1 when ``value >= threshold``;
* template = bitwise majority, exact majority tie -> 1.

E1 measured that this rule produces an all-ones template for every user.
E2 keeps that representation as the **primary** setting and adds one
pre-registered diagnostic setting that changes only the comparison operator
and tie rule (``value > threshold``, majority tie -> 0).  The diagnostic is
not used for the formal test evaluation; it exists to show whether the
failure is caused solely by the ``>=``/tie-to-1 choice.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import numpy as np

from ..preprocessing import BitQuantizer, hamming_distance, majority_template


@dataclass(frozen=True)
class QuantizerSpec:
    """A documented bit-generation rule.

    Parameters
    ----------
    name:
        Stable identifier written to result files.
    bit_rule:
        ``"ge"`` for the frozen E1 rule (``value >= threshold``) or ``"gt"``
        for the diagnostic strict rule (``value > threshold``).
    majority_tie:
        Value assigned when exactly half of the enrolment bits are 1.
    """

    name: str
    bit_rule: str
    majority_tie: int

    def __post_init__(self) -> None:
        if self.bit_rule not in ("ge", "gt"):
            raise ValueError("bit_rule must be 'ge' or 'gt'")
        if self.majority_tie not in (0, 1):
            raise ValueError("majority_tie must be 0 or 1")


@dataclass
class EnrolmentQuantizer:
    """Fitted per-user quantizer with an enrolment-only template.

    The object is fitted once on sessions 1-3 and never refitted on validation
    or test attempts.
    """

    spec: QuantizerSpec
    thresholds_: np.ndarray | None = field(default=None, init=False, repr=False)
    template_: np.ndarray | None = field(default=None, init=False, repr=False)
    majority_fractions_: np.ndarray | None = field(
        default=None, init=False, repr=False
    )
    _e1_quantizer: BitQuantizer | None = field(
        default=None, init=False, repr=False
    )

    @property
    def n_bits(self) -> int:
        if self.thresholds_ is None:
            raise RuntimeError("Quantizer was not fitted")
        return int(self.thresholds_.size)

    def fit(self, X_enrolment: np.ndarray) -> "EnrolmentQuantizer":
        X = np.asarray(X_enrolment, dtype=float)
        if X.ndim != 2 or X.shape[0] == 0 or X.shape[1] == 0:
            raise ValueError("X_enrolment must be a non-empty 2-D array")
        if not np.isfinite(X).all():
            raise ValueError("X_enrolment contains NaN or infinite values")

        if self.spec.bit_rule == "ge":
            # Exact E1 implementation, including its documented all-ones
            # behaviour.  Reusing it avoids a second, subtly different rule.
            self._e1_quantizer = BitQuantizer(
                majority_tie_value=self.spec.majority_tie
            ).fit(X)
            self.thresholds_ = self._e1_quantizer.thresholds_.copy()
            self.template_ = self._e1_quantizer.template_.copy()
            self.majority_fractions_ = (
                self._e1_quantizer.majority_fractions_.copy()
            )
        else:
            self.thresholds_ = np.median(X, axis=0)
            bits = (X > self.thresholds_).astype(np.uint8)
            self.majority_fractions_ = bits.mean(axis=0)
            self.template_ = majority_template(
                bits, tie_value=self.spec.majority_tie
            )
        return self

    def _check_fitted(self) -> None:
        if self.thresholds_ is None or self.template_ is None:
            raise RuntimeError("Quantizer must be fitted before use")

    def transform_bits(self, X: np.ndarray) -> np.ndarray:
        """Quantize fresh attempts with the unchanged enrolment thresholds."""
        self._check_fitted()
        X = np.asarray(X, dtype=float)
        if X.ndim != 2:
            raise ValueError("X must be a 2-D array")
        if X.shape[1] != self.thresholds_.shape[0]:
            raise ValueError(
                f"Expected {self.thresholds_.shape[0]} features, got {X.shape[1]}"
            )
        if not np.isfinite(X).all():
            raise ValueError("X contains NaN or infinite values")
        if self.spec.bit_rule == "ge":
            return (X >= self.thresholds_).astype(np.uint8)
        return (X > self.thresholds_).astype(np.uint8)

    def hamming(self, X: np.ndarray) -> np.ndarray:
        self._check_fitted()
        return hamming_distance(self.transform_bits(X), self.template_)

    @property
    def template(self) -> np.ndarray:
        self._check_fitted()
        return self.template_.copy()

    @property
    def is_constant_template(self) -> bool:
        self._check_fitted()
        return bool(np.all(self.template_ == self.template_[0]))

    def stability(self, X_enrolment: np.ndarray) -> dict[str, Any]:
        """Enrolment-only descriptive stability statistics."""
        self._check_fitted()
        bits = self.transform_bits(X_enrolment)
        agreement = (bits == self.template_).mean(axis=0)
        return {
            "mean_bit_agreement": float(agreement.mean()),
            "min_bit_agreement": float(agreement.min()),
            "unstable_bits_agreement_lt_0_8": int((agreement < 0.8).sum()),
            "template_ones": int(self.template_.sum()),
            "template_zeros": int((self.template_ == 0).sum()),
            "is_constant_template": self.is_constant_template,
        }

    def to_metadata(self) -> dict[str, Any]:
        self._check_fitted()
        return {
            "name": self.spec.name,
            "bit_rule": self.spec.bit_rule,
            "majority_tie": self.spec.majority_tie,
            "threshold_statistic": "enrolment median",
            "n_bits": self.n_bits,
            "template_ones": int(self.template_.sum()),
            "is_constant_template": self.is_constant_template,
        }


def fit_quantizer(
    X_enrolment: np.ndarray, spec: QuantizerSpec
) -> EnrolmentQuantizer:
    """Fit one quantizer specification on enrolment data only."""
    return EnrolmentQuantizer(spec).fit(X_enrolment)
