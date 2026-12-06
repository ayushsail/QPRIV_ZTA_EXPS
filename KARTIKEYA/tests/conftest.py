"""Shared pytest fixtures for E1."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest
import yaml

from src.data_loader import load_dataset, pseudonymize_subjects
from src.split_dataset import attach_split, build_split_manifest

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def config() -> dict:
    with open(PROJECT_ROOT / "configs" / "config.yaml", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="session")
def dataset_path() -> Path:
    return PROJECT_ROOT / "configs" / ".." / "data" / "raw" / "DSL-StrongPasswordData.csv"


@pytest.fixture(scope="session")
def raw_df(dataset_path: Path) -> pd.DataFrame:
    return load_dataset(dataset_path)


@pytest.fixture(scope="session")
def manifest(raw_df: pd.DataFrame, config: dict) -> pd.DataFrame:
    df, _mapping = pseudonymize_subjects(raw_df)
    return build_split_manifest(df, config)


@pytest.fixture(scope="session")
def prepared_df(raw_df: pd.DataFrame, manifest: pd.DataFrame) -> pd.DataFrame:
    df, _mapping = pseudonymize_subjects(raw_df)
    return attach_split(df, manifest)


@pytest.fixture()
def rng():
    import numpy as np

    return np.random.default_rng(20241202)
