"""Validation must fail loudly rather than silently dropping bad trials."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from src.data_loader import (
    DatasetValidationError,
    feature_matrix,
    validate_dataset,
)


def test_missing_value_is_detected(raw_df, config):
    df = raw_df.copy()
    df.loc[0, config["dataset"]["feature_columns"][0]] = np.nan
    with pytest.raises(DatasetValidationError, match="Missing values"):
        validate_dataset(df, config)


def test_non_finite_value_is_detected(raw_df, config):
    df = raw_df.copy()
    df.loc[0, config["dataset"]["feature_columns"][0]] = np.inf
    with pytest.raises(DatasetValidationError, match="Non-finite"):
        validate_dataset(df, config)


def test_duplicate_attempt_key_is_detected(raw_df, config):
    df = pd.concat([raw_df, raw_df.iloc[[0]]], ignore_index=True)
    with pytest.raises(DatasetValidationError, match="Duplicate"):
        validate_dataset(df, config)


def test_missing_subject_is_detected(raw_df, config):
    subject = raw_df["subject"].iloc[0]
    df = raw_df[raw_df["subject"] != subject].copy()
    with pytest.raises(DatasetValidationError, match="Expected 51 subjects"):
        validate_dataset(df, config)


def test_missing_column_is_detected(raw_df, config):
    df = raw_df.drop(columns=[config["dataset"]["feature_columns"][0]])
    with pytest.raises(DatasetValidationError, match="Missing feature columns"):
        validate_dataset(df, config)


def test_metadata_cannot_be_used_as_features(raw_df):
    with pytest.raises(DatasetValidationError, match="Metadata columns"):
        feature_matrix(raw_df, ["subject", "H.period"])


def test_validation_does_not_mutate_rows(raw_df, config):
    before = raw_df.copy(deep=True)
    report = validate_dataset(raw_df, config)
    assert report.n_rows == len(before)
    pd.testing.assert_frame_equal(raw_df, before)
