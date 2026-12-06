"""Load and validate the CMU Keystroke Dynamics Benchmark Dataset.

The dataset is kept read-only under ``data/raw/``.  Validation is deliberately
strict: trials are never silently dropped, imputed or "repaired".  Any missing
value, duplicate key or malformed row raises :class:`DatasetValidationError`.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

import numpy as np
import pandas as pd

METADATA_COLUMNS: tuple[str, ...] = ("subject", "sessionIndex", "rep")


class DatasetValidationError(ValueError):
    """Raised when the dataset does not satisfy the frozen E1 schema."""


def file_md5(path: str | Path, chunk_size: int = 1 << 20) -> str:
    """Return the lowercase MD5 hex digest of ``path``."""
    digest = hashlib.md5()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_sha256(path: str | Path, chunk_size: int = 1 << 20) -> str:
    """Return the lowercase SHA-256 hex digest of ``path``."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class DatasetReport:
    """Machine-readable summary of dataset validation."""

    path: str
    md5: str
    sha256: str
    n_rows: int
    n_subjects: int
    n_sessions: int
    reps_per_session_min: int
    reps_per_session_max: int
    n_features: int
    feature_columns: list[str]
    missing_values: int
    duplicate_keys: int
    negative_ud_values: int
    rows_per_subject_min: int
    rows_per_subject_max: int
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_dataset(path: str | Path) -> pd.DataFrame:
    """Read the CMU CSV without coercing or dropping any row."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found at {path}. See README.md for download instructions."
        )
    df = pd.read_csv(path)
    return df


def resolve_feature_columns(
    df: pd.DataFrame, config: Mapping[str, Any]
) -> list[str]:
    """Return the frozen 31 feature columns, checking metadata is excluded."""
    dataset_cfg = config["dataset"]
    expected = list(dataset_cfg["feature_columns"])
    metadata = list(dataset_cfg["metadata_columns"])

    if len(expected) != int(dataset_cfg["n_features"]):
        raise DatasetValidationError(
            "config dataset.feature_columns does not match dataset.n_features"
        )
    if set(expected) & set(metadata):
        raise DatasetValidationError(
            "subject/sessionIndex/rep must never be used as biometric features"
        )
    present = [c for c in expected if c in df.columns]
    missing = [c for c in expected if c not in df.columns]
    if missing:
        raise DatasetValidationError(f"Missing feature columns: {missing}")
    extra = [
        c
        for c in df.columns
        if c not in expected and c not in metadata
    ]
    if extra:
        raise DatasetValidationError(f"Unexpected non-feature columns: {extra}")
    return present


def validate_dataset(
    df: pd.DataFrame,
    config: Mapping[str, Any],
    *,
    path: str | Path | None = None,
) -> DatasetReport:
    """Validate schema, completeness and key uniqueness.

    The function accumulates all problems before raising so that a failed run
    reports every issue at once.  UD timings may legitimately be negative and
    are retained; they are counted for information only.
    """
    dataset_cfg = config["dataset"]
    metadata = list(dataset_cfg["metadata_columns"])
    features = list(dataset_cfg["feature_columns"])
    errors: list[str] = []
    warnings: list[str] = []

    missing_meta = [c for c in metadata if c not in df.columns]
    missing_feat = [c for c in features if c not in df.columns]
    if missing_meta:
        errors.append(f"Missing metadata columns: {missing_meta}")
    if missing_feat:
        errors.append(f"Missing feature columns: {missing_feat}")

    unexpected = [
        c for c in df.columns if c not in metadata and c not in features
    ]
    if unexpected:
        errors.append(f"Unexpected columns: {unexpected}")

    # Do not continue with an incomplete schema.
    if errors:
        raise DatasetValidationError("; ".join(errors))

    n_rows = int(len(df))
    n_subjects = int(df["subject"].nunique())
    n_sessions = int(df["sessionIndex"].nunique())
    missing_values = int(df.isna().sum().sum())

    if missing_values:
        by_col = df.isna().sum()
        by_col = by_col[by_col > 0].to_dict()
        errors.append(f"Missing values detected (not imputed): {by_col}")

    duplicate_keys = int(
        df.duplicated(subset=list(METADATA_COLUMNS), keep=False).sum()
    )
    if duplicate_keys:
        errors.append(
            f"Duplicate (subject, sessionIndex, rep) keys: {duplicate_keys} rows"
        )

    if n_subjects != int(dataset_cfg["n_subjects"]):
        errors.append(
            f"Expected {dataset_cfg['n_subjects']} subjects, found {n_subjects}"
        )
    if n_sessions != int(dataset_cfg["n_sessions"]):
        errors.append(
            f"Expected {dataset_cfg['n_sessions']} sessions, found {n_sessions}"
        )

    sessions = sorted(pd.unique(df["sessionIndex"]))
    expected_sessions = list(range(1, int(dataset_cfg["n_sessions"]) + 1))
    if sessions != expected_sessions:
        errors.append(
            f"Session indices must be {expected_sessions}, found {sessions}"
        )

    reps_min = int(df["rep"].min())
    reps_max = int(df["rep"].max())
    expected_reps = int(dataset_cfg["reps_per_session"])
    if reps_min != 1 or reps_max != expected_reps:
        errors.append(
            f"Repetitions must run 1..{expected_reps}, found {reps_min}..{reps_max}"
        )

    per_session = df.groupby(["subject", "sessionIndex"], observed=True).size()
    bad_session_counts = per_session[per_session != expected_reps]
    if len(bad_session_counts):
        errors.append(
            "Every subject-session must contain exactly "
            f"{expected_reps} repetitions; violations: "
            f"{bad_session_counts.head(10).to_dict()}"
        )

    per_subject_rows = df.groupby("subject", observed=True).size()
    expected_rows = expected_reps * int(dataset_cfg["n_sessions"])
    bad_subject_rows = per_subject_rows[per_subject_rows != expected_rows]
    if len(bad_subject_rows):
        errors.append(
            f"Every subject must contribute {expected_rows} rows; violations: "
            f"{bad_subject_rows.head(10).to_dict()}"
        )

    # Numeric and finite feature checks.
    non_numeric = [
        c for c in features if not pd.api.types.is_numeric_dtype(df[c])
    ]
    if non_numeric:
        errors.append(f"Non-numeric feature columns: {non_numeric}")
    else:
        values = df[features].to_numpy(dtype=float)
        if not np.isfinite(values).all():
            bad = int((~np.isfinite(values)).sum())
            errors.append(f"Non-finite feature values detected: {bad}")

    ud_columns = [c for c in features if c.startswith("UD.")]
    negative_ud_values = (
        int((df[ud_columns].to_numpy(dtype=float) < 0).sum())
        if ud_columns
        else 0
    )
    if negative_ud_values:
        warnings.append(
            "Negative UD timings are present and have been retained "
            f"({negative_ud_values} values)."
        )

    report = DatasetReport(
        path=str(path) if path is not None else "<in-memory>",
        md5=file_md5(path) if path is not None and Path(path).exists() else "",
        sha256=(
            file_sha256(path)
            if path is not None and Path(path).exists()
            else ""
        ),
        n_rows=n_rows,
        n_subjects=n_subjects,
        n_sessions=n_sessions,
        reps_per_session_min=reps_min,
        reps_per_session_max=reps_max,
        n_features=len(features),
        feature_columns=features,
        missing_values=missing_values,
        duplicate_keys=duplicate_keys,
        negative_ud_values=negative_ud_values,
        rows_per_subject_min=int(per_subject_rows.min()),
        rows_per_subject_max=int(per_subject_rows.max()),
        errors=errors,
        warnings=warnings,
    )

    if errors:
        raise DatasetValidationError("; ".join(errors))
    return report


def pseudonymize_subjects(
    df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Add a deterministic ``U001``-style label for every raw subject.

    The raw CMU subject labels (e.g. ``s002``) are already pseudonyms, but the
    exported result files use the U-label so that no direct dataset identifier
    is published.  The mapping is written to ``configs/`` for local
    reproducibility only.
    """
    subjects = sorted(df["subject"].astype(str).unique())
    width = max(3, len(str(len(subjects))))
    mapping = pd.DataFrame(
        {
            "subject": subjects,
            "subject_pseudonym": [
                f"U{i:0{width}d}" for i in range(1, len(subjects) + 1)
            ],
        }
    )
    out = df.merge(mapping, on="subject", how="left", validate="many_to_one")
    if out["subject_pseudonym"].isna().any():
        raise DatasetValidationError("Failed to pseudonymize every subject")
    return out, mapping


def feature_matrix(df: pd.DataFrame, feature_columns: Iterable[str]) -> np.ndarray:
    """Extract a float feature matrix and reject metadata leakage."""
    columns = list(feature_columns)
    forbidden = {"subject", "sessionIndex", "rep", "subject_pseudonym"}
    if forbidden & set(columns):
        raise DatasetValidationError(
            f"Metadata columns cannot be used as biometric features: "
            f"{sorted(forbidden & set(columns))}"
        )
    return df[columns].to_numpy(dtype=float)
