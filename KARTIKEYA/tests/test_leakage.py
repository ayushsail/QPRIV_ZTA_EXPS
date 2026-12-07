"""Leakage-prevention tests: fit statistics must come from enrolment only."""

from __future__ import annotations

import numpy as np
import pandas as pd

from src.behavioral_model import MahalanobisDetector
from src.preprocessing import BitQuantizer, Standardizer


def _frames(prepared_df, config):
    user = sorted(prepared_df["subject_pseudonym"].unique())[0]
    own = prepared_df["subject_pseudonym"] == user
    features = list(config["dataset"]["feature_columns"])
    return {
        "enrol": prepared_df[own & (prepared_df["split"] == "enrolment")][features].to_numpy(float),
        "validation": prepared_df[own & (prepared_df["split"] == "validation")][features].to_numpy(float),
        "test": prepared_df[own & (prepared_df["split"] == "test")][features].to_numpy(float),
        "all": prepared_df[features].to_numpy(float),
    }


def test_standardizer_uses_enrolment_mean(prepared_df, config):
    frames = _frames(prepared_df, config)
    scaler = Standardizer().fit(frames["enrol"])
    assert np.allclose(scaler.mean_, frames["enrol"].mean(axis=0))
    # It is very unlikely that the full-data mean equals the enrolment mean.
    assert not np.allclose(scaler.mean_, frames["all"].mean(axis=0))


def test_standardizer_parameters_do_not_change_when_scoring_test(prepared_df, config):
    frames = _frames(prepared_df, config)
    scaler = Standardizer().fit(frames["enrol"])
    mean_before = scaler.mean_.copy()
    scale_before = scaler.scale_.copy()
    scaler.transform(frames["test"])
    assert np.array_equal(scaler.mean_, mean_before)
    assert np.array_equal(scaler.scale_, scale_before)


def test_quantizer_thresholds_are_enrolment_medians(prepared_df, config):
    frames = _frames(prepared_df, config)
    quantizer = BitQuantizer().fit(frames["enrol"])
    assert np.allclose(quantizer.thresholds_, np.median(frames["enrol"], axis=0))
    assert not np.allclose(quantizer.thresholds_, np.median(frames["all"], axis=0))


def test_quantizer_thresholds_are_unchanged_by_test_attempts(prepared_df, config):
    frames = _frames(prepared_df, config)
    quantizer = BitQuantizer().fit(frames["enrol"])
    thresholds_before = quantizer.thresholds_.copy()
    template_before = quantizer.template_.copy()
    quantizer.hamming(frames["test"])
    quantizer.transform_bits(frames["validation"])
    assert np.array_equal(quantizer.thresholds_, thresholds_before)
    assert np.array_equal(quantizer.template_, template_before)


def test_model_threshold_is_frozen(prepared_df, config):
    frames = _frames(prepared_df, config)
    model = MahalanobisDetector().fit(frames["enrol"])
    model.set_threshold(1.2345)
    model.distance(frames["test"])
    assert model.threshold_ == 1.2345


def test_mahalanobis_mean_is_enrolment_mean(prepared_df, config):
    frames = _frames(prepared_df, config)
    model = MahalanobisDetector().fit(frames["enrol"])
    assert np.allclose(model.mean_, frames["enrol"].mean(axis=0))
    assert not np.allclose(model.mean_, frames["all"].mean(axis=0))


def test_no_attempt_key_crosses_splits(manifest):
    key = (
        manifest["subject_pseudonym"].astype(str)
        + "|"
        + manifest["sessionIndex"].astype(str)
        + "|"
        + manifest["rep"].astype(str)
    )
    frame = manifest.assign(key=key)
    assert frame.groupby("key", observed=True)["split"].nunique().max() == 1
