"""Temporal split and split-manifest integrity tests."""

from __future__ import annotations

import pandas as pd
import pytest

from src.data_loader import pseudonymize_subjects
from src.split_dataset import (
    SPLIT_NAMES,
    attach_split,
    build_split_manifest,
    session_to_split,
    validate_split_manifest,
)


def test_frozen_session_mapping(config):
    assert session_to_split(config) == {
        1: "enrolment",
        2: "enrolment",
        3: "enrolment",
        4: "validation",
        5: "test",
        6: "test",
        7: "test",
        8: "test",
    }


def test_manifest_counts(manifest):
    counts = manifest["split"].value_counts().to_dict()
    assert counts == {"enrolment": 7_650, "validation": 2_550, "test": 10_200}


def test_manifest_covers_every_attempt(manifest, raw_df):
    assert len(manifest) == len(raw_df)
    assert manifest["row_index"].is_unique
    assert set(manifest["row_index"]) == set(raw_df.index)


def test_each_subject_has_exact_split_counts(manifest):
    counts = (
        manifest.groupby(["subject_pseudonym", "split"], observed=True)
        .size()
        .unstack(fill_value=0)
    )
    assert (counts["enrolment"] == 150).all()
    assert (counts["validation"] == 50).all()
    assert (counts["test"] == 200).all()


def test_split_sessions_are_exactly_frozen(manifest, config):
    summary = validate_split_manifest(manifest, config)
    assert summary["observed_sessions"]["enrolment"] == [1, 2, 3]
    assert summary["observed_sessions"]["validation"] == [4]
    assert summary["observed_sessions"]["test"] == [5, 6, 7, 8]
    assert summary["rows_per_split"] == {
        "enrolment": 7_650,
        "validation": 2_550,
        "test": 10_200,
    }


def test_attempts_are_disjoint_across_splits(manifest):
    keys = {}
    for split in SPLIT_NAMES:
        subset = manifest[manifest["split"] == split]
        keys[split] = set(
            zip(
                subset["subject_pseudonym"],
                subset["sessionIndex"],
                subset["rep"],
            )
        )
    assert keys["enrolment"].isdisjoint(keys["validation"])
    assert keys["enrolment"].isdisjoint(keys["test"])
    assert keys["validation"].isdisjoint(keys["test"])
    assert sum(len(value) for value in keys.values()) == len(manifest)


def test_attach_split_aligns_rows(raw_df, manifest):
    df, _mapping = pseudonymize_subjects(raw_df)
    attached = attach_split(df, manifest)
    assert len(attached) == len(df)
    assert attached["split"].notna().all()
    assert set(attached["split"]) == set(SPLIT_NAMES)


def test_manifest_tampering_with_test_session_is_rejected(manifest, config):
    tampered = manifest.copy()
    row = tampered[tampered["split"] == "test"].index[0]
    tampered.loc[row, "split"] = "enrolment"
    with pytest.raises(ValueError):
        validate_split_manifest(tampered, config)


def test_leaked_attempt_key_is_rejected(manifest, config):
    leaked = manifest.iloc[[0]].copy()
    leaked["row_index"] = manifest["row_index"].max() + 1
    leaked["split"] = "test"
    tampered = pd.concat([manifest, leaked], ignore_index=True)
    with pytest.raises(ValueError):
        validate_split_manifest(tampered, config)


def test_manifest_has_no_raw_subject_identifier(manifest):
    assert "subject" not in manifest.columns
    assert "subject_pseudonym" in manifest.columns
    assert manifest["subject_pseudonym"].str.startswith("U").all()
