"""Dataset loading and schema tests."""

from __future__ import annotations

import numpy as np
import pandas as pd

from src.data_loader import (
    file_md5,
    file_sha256,
    resolve_feature_columns,
    validate_dataset,
)


def test_dataset_file_exists(dataset_path):
    assert dataset_path.exists(), "CMU CSV is missing; see README.md"
    assert dataset_path.stat().st_size > 1_000_000


def test_dataset_shape_and_columns(raw_df, config):
    assert raw_df.shape == (20_400, 34)
    metadata = list(config["dataset"]["metadata_columns"])
    features = list(config["dataset"]["feature_columns"])
    assert list(raw_df.columns) == metadata + features
    assert len(features) == 31


def test_subject_session_repetition_counts(raw_df):
    assert raw_df["subject"].nunique() == 51
    assert sorted(raw_df["sessionIndex"].unique()) == list(range(1, 9))
    assert (raw_df["rep"].min(), raw_df["rep"].max()) == (1, 50)
    per_subject = raw_df.groupby("subject").size()
    assert (per_subject == 400).all()


def test_no_missing_values(raw_df):
    assert int(raw_df.isna().sum().sum()) == 0


def test_no_duplicate_attempt_keys(raw_df):
    duplicated = raw_df.duplicated(
        subset=["subject", "sessionIndex", "rep"], keep=False
    )
    assert int(duplicated.sum()) == 0


def test_official_hashes(dataset_path, config):
    assert file_md5(dataset_path) == config["dataset"]["expected_md5"]
    assert file_sha256(dataset_path) == config["dataset"]["expected_sha256"]


def test_validate_dataset_passes(raw_df, config, dataset_path):
    report = validate_dataset(raw_df, config, path=dataset_path)
    assert report.n_rows == 20_400
    assert report.n_subjects == 51
    assert report.n_sessions == 8
    assert report.n_features == 31
    assert report.missing_values == 0
    assert report.duplicate_keys == 0
    assert report.errors == []
    assert report.negative_ud_values > 0


def test_feature_columns_exclude_metadata(raw_df, config):
    features = resolve_feature_columns(raw_df, config)
    assert len(features) == 31
    assert not {"subject", "sessionIndex", "rep"} & set(features)
    assert all(
        column.startswith(("H.", "DD.", "UD.")) for column in features
    )


def test_negative_ud_values_are_retained(raw_df, config):
    ud_columns = [c for c in config["dataset"]["feature_columns"] if c.startswith("UD.")]
    assert len(ud_columns) == 10
    assert np.any(raw_df[ud_columns].to_numpy(dtype=float) < 0)
    # Validation must not remove or clip those values.
    before = raw_df[ud_columns].to_numpy(dtype=float).sum()
    validate_dataset(raw_df, config)
    after = raw_df[ud_columns].to_numpy(dtype=float).sum()
    assert np.isclose(before, after)


def test_feature_extraction_returns_float_matrix(raw_df, config):
    from src.data_loader import feature_matrix

    features = config["dataset"]["feature_columns"]
    X = feature_matrix(raw_df, features)
    assert X.shape == (20_400, 31)
    assert X.dtype == np.float64
    assert np.isfinite(X).all()
