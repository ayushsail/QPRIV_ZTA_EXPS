"""Quantization-analysis tests for the frozen 31-bit representation."""

from __future__ import annotations

import numpy as np

from src.quantization import fit_quantizer, quantized_hamming, template_stability


def test_thresholds_are_enrolment_medians():
    rng = np.random.default_rng(7)
    X = rng.normal(size=(21, 4))
    quantizer = fit_quantizer(X)
    assert np.allclose(quantizer.thresholds_, np.median(X, axis=0))


def test_bits_use_unchanged_thresholds():
    X_enrol = np.array([[0.0, 1.0], [2.0, 3.0], [4.0, 5.0]])
    quantizer = fit_quantizer(X_enrol)
    thresholds = quantizer.thresholds_.copy()
    X_fresh = np.array([[-1.0, 4.0], [3.0, 2.0]])
    bits = quantizer.transform_bits(X_fresh)
    assert np.array_equal(quantizer.thresholds_, thresholds)
    assert bits.tolist() == [[0, 1], [1, 0]]


def test_hamming_against_template():
    X_enrol = np.array(
        [
            [0.0, 0.0, 0.0],
            [0.0, 0.0, 0.0],
            [1.0, 1.0, 1.0],
        ]
    )
    quantizer = fit_quantizer(X_enrol)
    # Median is [0, 0, 0]; '>=' maps every enrolment bit to 1 and the frozen
    # tie->1 majority rule therefore gives an all-ones template.
    assert quantizer.template_.tolist() == [1, 1, 1]
    distances = quantized_hamming(
        quantizer,
        np.array(
            [
                [1.0, 1.0, 1.0],
                [-1.0, 1.0, 1.0],
                [-1.0, -1.0, -1.0],
            ]
        ),
    )
    assert distances.tolist() == [0, 1, 3]


def test_template_stability_summary():
    bits = np.array([[0, 0], [0, 1], [0, 0], [0, 0]], dtype=np.uint8)
    template = np.array([0, 0], dtype=np.uint8)
    summary = template_stability(bits, template)
    assert summary["mean_bit_agreement"] == 0.875
    assert summary["min_bit_agreement"] == 0.75
    assert summary["unstable_bits_agreement_lt_0_8"] == 1
