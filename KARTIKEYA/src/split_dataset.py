"""Temporal train/validation/test split for E1.

Frozen split (per subject):
    sessions 1-3 -> enrolment (150 attempts)
    session 4   -> validation (50 attempts)
    sessions 5-8 -> test (200 attempts)

The split is by whole sessions.  No repetition, sliding window or attempt is
shared between splits.
"""

from __future__ import annotations

from itertools import combinations
from pathlib import Path
from typing import Any, Mapping

import pandas as pd

SPLIT_NAMES: tuple[str, ...] = ("enrolment", "validation", "test")


def session_to_split(config: Mapping[str, Any]) -> dict[int, str]:
    """Return the frozen session -> split mapping."""
    split_cfg = config["split"]
    mapping: dict[int, str] = {}
    for name, key in (
        ("enrolment", "enrolment_sessions"),
        ("validation", "validation_sessions"),
        ("test", "test_sessions"),
    ):
        for session in split_cfg[key]:
            session = int(session)
            if session in mapping:
                raise ValueError(
                    f"Session {session} assigned to both {mapping[session]} and {name}"
                )
            mapping[session] = name
    return dict(sorted(mapping.items()))


def build_split_manifest(
    df: pd.DataFrame, config: Mapping[str, Any]
) -> pd.DataFrame:
    """Build one manifest row per attempt.

    Columns are pseudonymous only: the raw dataset ``subject`` column is not
    exported in the manifest.
    """
    if "subject_pseudonym" not in df.columns:
        raise ValueError("Call pseudonymize_subjects() before building the manifest")

    mapping = session_to_split(config)
    sessions = df["sessionIndex"].astype(int)
    unknown = sorted(set(sessions.unique()) - set(mapping))
    if unknown:
        raise ValueError(f"Sessions not covered by the frozen split: {unknown}")

    manifest = pd.DataFrame(
        {
            "row_index": df.index.to_numpy(),
            "subject_pseudonym": df["subject_pseudonym"].to_numpy(),
            "sessionIndex": sessions.to_numpy(),
            "rep": df["rep"].astype(int).to_numpy(),
            "split": sessions.map(mapping).to_numpy(),
        }
    )
    return manifest


def validate_split_manifest(
    manifest: pd.DataFrame, config: Mapping[str, Any]
) -> dict[str, Any]:
    """Assert the manifest is complete, disjoint and matches the frozen split.

    Returns a JSON-serialisable summary.
    """
    required = {"row_index", "subject_pseudonym", "sessionIndex", "rep", "split"}
    missing = required - set(manifest.columns)
    if missing:
        raise ValueError(f"Split manifest is missing columns: {sorted(missing)}")

    if manifest["row_index"].duplicated().any():
        raise ValueError("Split manifest contains duplicate row_index values")
    if manifest[["subject_pseudonym", "sessionIndex", "rep"]].duplicated().any():
        raise ValueError("Split manifest contains duplicate attempt keys")
    if set(manifest["split"]) - set(SPLIT_NAMES):
        raise ValueError(f"Unknown split labels: {set(manifest['split']) - set(SPLIT_NAMES)}")

    mapping = session_to_split(config)
    observed = (
        manifest.groupby("split")["sessionIndex"]
        .agg(lambda s: sorted(set(int(v) for v in s)))
        .to_dict()
    )
    expected = {
        name: sorted(s for s, n in mapping.items() if n == name)
        for name in SPLIT_NAMES
    }
    for name in SPLIT_NAMES:
        if observed.get(name, []) != expected[name]:
            raise ValueError(
                f"Split {name} uses sessions {observed.get(name, [])}, "
                f"expected {expected[name]}"
            )

    # No attempt key may appear in more than one split.
    keys = manifest.assign(
        attempt_key=(
            manifest["subject_pseudonym"].astype(str)
            + "|"
            + manifest["sessionIndex"].astype(str)
            + "|"
            + manifest["rep"].astype(str)
        )
    )
    grouped = {
        name: set(group["attempt_key"])
        for name, group in keys.groupby("split", observed=True)
    }
    for left, right in combinations(SPLIT_NAMES, 2):
        overlap = grouped[left] & grouped[right]
        if overlap:
            raise ValueError(
                f"Leakage: {len(overlap)} attempts appear in both {left} and {right}"
            )

    # Every subject must contribute all three splits.
    per_subject = (
        manifest.groupby("subject_pseudonym")["split"].agg(set).to_dict()
    )
    incomplete = {
        subject: sorted(splits)
        for subject, splits in per_subject.items()
        if set(splits) != set(SPLIT_NAMES)
    }
    if incomplete:
        raise ValueError(f"Subjects missing a split: {incomplete}")

    counts = manifest.groupby("split", observed=True).size().to_dict()
    return {
        "session_mapping": mapping,
        "expected_sessions": expected,
        "observed_sessions": observed,
        "rows_per_split": {name: int(counts.get(name, 0)) for name in SPLIT_NAMES},
        "n_subjects": int(manifest["subject_pseudonym"].nunique()),
        "n_attempts": int(len(manifest)),
    }


def attach_split(df: pd.DataFrame, manifest: pd.DataFrame) -> pd.DataFrame:
    """Return a copy of ``df`` with the manifest's split label attached."""
    if len(df) != len(manifest):
        raise ValueError("Dataset and manifest have different lengths")
    split_by_row = manifest.set_index("row_index")["split"]
    missing = set(df.index) - set(split_by_row.index)
    if missing:
        raise ValueError(f"Manifest does not cover {len(missing)} dataset rows")
    out = df.copy()
    out["split"] = split_by_row.loc[df.index].to_numpy()
    return out


def split_counts(manifest: pd.DataFrame) -> dict[str, int]:
    """Return the number of attempts in each split."""
    return {
        name: int((manifest["split"] == name).sum()) for name in SPLIT_NAMES
    }


def write_split_manifest(manifest: pd.DataFrame, path: str | Path) -> None:
    """Write the split manifest as CSV, creating parent directories."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    manifest.to_csv(path, index=False)
