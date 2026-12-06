"""Quantizer consistency tests for E2."""

from __future__ import annotations

import numpy as np
import pytest

from src.fuzzy.quantizer import EnrolmentQuantizer, QuantizerSpec, fit_quantizer
from src.preprocessing import BitQuantizer

PRIMARY = QuantizerSpec("median_ge_tie1", "ge", 1)
DIAGNOSTIC = QuantizerSpec("median_gt_tie0", "gt", 0)


def _dataset(seed: int = 21, n: int = 60) -> np.ndarray:
    rng = np.random.default_rng(seed)
    return rng.normal(size=(n, 31)) + rng.normal(size=(1, 31))


def test_thresholds_are_enrolment_medians() -> None:
    X = _dataset()
    quantizer = fit_quantizer(X, PRIMARY)
    assert np.allclose(quantizer.thresholds_, np.median(X, axis=0))


def test_primary_matches_frozen_e1_quantizer() -> None:
    X = _dataset()
    e1 = BitQuantizer(majority_tie_value=1).fit(X)
    ours = fit_quantizer(X, PRIMARY)
    assert np.array_equal(ours.thresholds_, e1.thresholds_)
    assert np.array_equal(ours.template, e1.template_)
    fresh = _dataset(seed=22)
    assert np.array_equal(ours.transform_bits(fresh), e1.transform_bits(fresh))


def test_fresh_data_never_refits_thresholds() -> None:
    X = _dataset()
    quantizer = fit_quantizer(X, PRIMARY)
    before = quantizer.thresholds_.copy()
    template_before = quantizer.template.copy()
    quantizer.transform_bits(_dataset(seed=99) * 10.0)
    assert np.array_equal(quantizer.thresholds_, before)
    assert np.array_equal(quantizer.template, template_before)


def test_equality_maps_to_one_in_primary_rule() -> None:
    X = np.array(
        [
            [1.0, 2.0],
            [1.0, 2.0],
            [1.0, 2.0],
            [3.0, 4.0],
        ]
    )
    quantizer = fit_quantizer(X, PRIMARY)
    # The median equals the first three rows, so equality must produce ones
    # and the majority template must be all ones.
    assert np.array_equal(quantizer.template, np.ones(2, dtype=np.uint8))
    assert int(quantizer.stability(X)["template_ones"]) == 2


def test_strict_rule_maps_equality_to_zero() -> None:
    X = np.array(
        [
            [1.0, 2.0],
            [1.0, 2.0],
            [1.0, 2.0],
            [3.0, 4.0],
        ]
    )
    quantizer = fit_quantizer(X, DIAGNOSTIC)
    assert np.array_equal(quantizer.template, np.zeros(2, dtype=np.uint8))
    bits = quantizer.transform_bits(X)
    assert np.array_equal(
        bits, np.array([[0, 0], [0, 0], [0, 0], [1, 1]], dtype=np.uint8)
    )


def test_bad_inputs_are_rejected() -> None:
    with pytest.raises(ValueError):
        QuantizerSpec("bad", "le", 1)
    with pytest.raises(ValueError):
        QuantizerSpec("bad", "ge", 2)
    quantizer = EnrolmentQuantizer(PRIMARY)
    with pytest.raises(RuntimeError):
        _ = quantizer.template
    with pytest.raises(ValueError):
        fit_quantizer(np.empty((0, 31)), PRIMARY)
    fitted = fit_quantizer(_dataset(), PRIMARY)
    with pytest.raises(ValueError):
        fitted.transform_bits(np.zeros((2, 30)))


def test_hamming_counts_disagreements() -> None:
    X = np.array([[0.0, 0.0], [0.0, 0.0], [1.0, 1.0]])
    quantizer = fit_quantizer(X, PRIMARY)
    # Enrolment template is all ones because of the tie rule.
    fresh = np.array([[-1.0, -1.0], [0.0, 0.0]])
    assert quantizer.hamming(fresh).tolist() == [2, 0]
