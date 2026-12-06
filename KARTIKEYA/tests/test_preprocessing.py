"""Feature scaling and bit-quantizer unit tests."""

from __future__ import annotations

import numpy as np
import pytest

from src.preprocessing import (
    BitQuantizer,
    Standardizer,
    hamming_distance,
    majority_template,
)


def test_standardizer_centres_and_scales():
    X = np.array([[0.0, 2.0], [2.0, 4.0], [4.0, 6.0]])
    scaler = Standardizer(ddof=0).fit(X)
    Z = scaler.transform(X)
    assert np.allclose(Z.mean(axis=0), 0.0)
    assert np.allclose(Z.std(axis=0), 1.0)


def test_standardizer_zero_variance_uses_unit_scale():
    X = np.array([[1.0, 2.0], [1.0, 4.0], [1.0, 6.0]])
    scaler = Standardizer(ddof=0).fit(X)
    assert scaler.scale_[0] == 1.0
    assert np.isfinite(scaler.transform(X)).all()


def test_standardizer_rejects_wrong_feature_count():
    scaler = Standardizer().fit(np.ones((3, 2)))
    with pytest.raises(ValueError):
        scaler.transform(np.ones((2, 3)))


def test_standardizer_rejects_non_finite():
    with pytest.raises(ValueError):
        Standardizer().fit(np.array([[1.0, np.nan]]))


def test_bit_rule_is_greater_or_equal():
    X_enrol = np.array([[1.0, 2.0], [1.0, 3.0]])
    quantizer = BitQuantizer().fit(X_enrol)
    # Median is [1.0, 2.5]; equality on the first feature must give bit 1.
    assert np.allclose(quantizer.thresholds_, [1.0, 2.5])
    bits = quantizer.transform_bits(np.array([[1.0, 2.5], [0.999, 2.499]]))
    assert bits.tolist() == [[1, 1], [0, 0]]


def test_majority_template_tie_breaks_to_one():
    bits = np.array([[0, 0], [1, 1]], dtype=np.uint8)
    assert majority_template(bits, tie_value=1).tolist() == [1, 1]
    assert majority_template(bits, tie_value=0).tolist() == [0, 0]


def test_quantizer_template_is_majority():
    X_enrol = np.array(
        [
            [0.0, 10.0],
            [0.0, 10.0],
            [10.0, 0.0],
        ]
    )
    quantizer = BitQuantizer().fit(X_enrol)
    # Feature 0: bits [1,1,1] -> 1; feature 1: bits [1,1,0] -> 1.
    assert quantizer.template_.tolist() == [1, 1]
    assert quantizer.majority_fractions_.tolist() == pytest.approx([1.0, 2 / 3])


def test_median_threshold_majority_is_all_ones_with_tie_to_one():
    """Document the known consequence of median + '>=' + tie->1.

    A median threshold guarantees at least half of the enrolment bits are 1
    for every feature.  Therefore each bit's majority is either 1 or an exact
    tie, and the frozen tie->1 rule yields an all-ones template.  This is
    reported as an E1 finding; it is not silently "fixed".
    """
    rng = np.random.default_rng(11)
    X_enrol = rng.normal(size=(150, 8))
    quantizer = BitQuantizer(majority_tie_value=1).fit(X_enrol)
    assert quantizer.template_.tolist() == [1] * 8
    assert np.all(quantizer.majority_fractions_ >= 0.5)


def test_tie_to_zero_produces_non_degenerate_template_for_exact_halves():
    rng = np.random.default_rng(12)
    X_enrol = rng.normal(size=(150, 8))
    quantizer = BitQuantizer(majority_tie_value=0).fit(X_enrol)
    # Continuous data: 75 values below and 75 at/above each median, so every
    # bit is an exact tie and the tie->0 template is all zeros.
    assert quantizer.template_.tolist() == [0] * 8


def test_hamming_distance_known_values():
    bits = np.array([[0, 0, 0], [1, 0, 1]], dtype=np.uint8)
    template = np.array([0, 0, 1], dtype=np.uint8)
    assert hamming_distance(bits, template).tolist() == [1, 1]


def test_quantizer_rejects_wrong_width():
    quantizer = BitQuantizer().fit(np.ones((2, 3)))
    with pytest.raises(ValueError):
        quantizer.hamming(np.ones((2, 2)))
