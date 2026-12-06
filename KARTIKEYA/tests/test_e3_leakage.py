"""Leakage and threat-model tests for E3.

The important guarantee is behavioural, not just a comment: changing a target
user's test attempts must not change any attacker model fitted for that user.
"""

from __future__ import annotations

import copy
from typing import Any

import numpy as np
import pandas as pd
import pytest

from src.entropy.pipeline import (
    Representation,
    auxiliary_corpus,
    build_representation,
    fit_guessing_model,
)
from src.entropy.side_information import (
    SCENARIOS,
    build_scenario_model,
    quantize_with_thresholds,
    scenario_metadata,
    schema_group_ids,
)


def make_representation(
    *,
    n_users: int = 4,
    n_bits: int = 5,
    seed: int = 0,
) -> Representation:
    rng = np.random.default_rng(seed)
    users = [f"U{index:03d}" for index in range(n_users)]
    bits: dict[str, dict[str, np.ndarray]] = {}
    raw: dict[str, dict[str, np.ndarray]] = {}
    templates: dict[str, np.ndarray] = {}
    thresholds: dict[str, np.ndarray] = {}
    sessions: dict[str, dict[str, np.ndarray]] = {}
    reps: dict[str, dict[str, np.ndarray]] = {}
    sizes = {"enrolment": 40, "validation": 10, "test": 20}
    session_values = {"enrolment": 1, "validation": 4, "test": 5}
    for user in users:
        bits[user] = {}
        raw[user] = {}
        sessions[user] = {}
        reps[user] = {}
        templates[user] = np.ones(n_bits, dtype=np.uint8)
        thresholds[user] = rng.normal(size=n_bits)
        for split, size in sizes.items():
            bits[user][split] = rng.integers(0, 2, size=(size, n_bits), dtype=np.uint8)
            raw[user][split] = rng.normal(size=(size, n_bits))
            sessions[user][split] = np.full(size, session_values[split], dtype=int)
            reps[user][split] = np.arange(size, dtype=int)
    return Representation(
        users=users,
        feature_names=[f"f{index}" for index in range(n_bits)],
        templates=templates,
        thresholds=thresholds,
        bits=bits,
        raw=raw,
        sessions=sessions,
        reps=reps,
    )


def make_config() -> dict[str, Any]:
    return {
        "guess": {"smoothing": 1.0, "schema_shrinkage": 0.5},
        "entropy": {"bootstrap_seed": 20241202},
    }


def test_auxiliary_corpus_excludes_target() -> None:
    representation = make_representation()
    target = representation.users[0]
    corpus = auxiliary_corpus(representation, target)
    assert target not in corpus["users"]
    assert len(corpus["users"]) == len(representation.users) - 1
    expected = np.vstack(
        [representation.bits[user]["enrolment"] for user in representation.users[1:]]
    )
    assert np.array_equal(corpus["bits"], expected)
    assert corpus["target_test_attempts_used_in_fit"] == 0


@pytest.mark.parametrize(
    "scenario",
    ["S0_aux_only", "S1_public_quantizer", "S2_task_metadata", "S3_target_template"],
)
def test_mutating_target_test_does_not_change_model(scenario: str) -> None:
    representation = make_representation(seed=3)
    if scenario == "S2_task_metadata":
        representation.feature_names = [
            "H.a", "DD.a", "UD.a", "H.b", "DD.b"
        ]
    target = representation.users[0]
    config = make_config()
    model_before, metadata = fit_guessing_model(
        representation, scenario, "attempt", target, config
    )
    candidates_before, scores_before = model_before.top_candidates(32)

    mutated = copy.deepcopy(representation)
    mutated.bits[target]["test"] = 1 - mutated.bits[target]["test"]
    mutated.raw[target]["test"] = mutated.raw[target]["test"] + 1000.0
    model_after, _ = fit_guessing_model(
        mutated, scenario, "attempt", target, config
    )
    candidates_after, scores_after = model_after.top_candidates(32)

    assert np.array_equal(candidates_before, candidates_after)
    assert np.allclose(scores_before, scores_after)
    assert metadata["target_test_attempts_used_in_fit"] == 0
    assert metadata["aux_users"] == len(representation.users) - 1


def test_target_template_not_used_by_baseline_attempt_model() -> None:
    representation = make_representation(seed=4)
    target = representation.users[0]
    config = make_config()
    model_before, _ = fit_guessing_model(
        representation, "S0_aux_only", "attempt", target, config
    )
    before, _ = model_before.top_candidates(16)
    mutated = copy.deepcopy(representation)
    mutated.templates[target] = 1 - mutated.templates[target]
    model_after, _ = fit_guessing_model(
        mutated, "S0_aux_only", "attempt", target, config
    )
    after, _ = model_after.top_candidates(16)
    assert np.array_equal(before, after)


def test_s3_requires_auxiliary_templates() -> None:
    representation = make_representation(seed=5)
    config = make_config()
    with pytest.raises(ValueError):
        build_scenario_model(
            "S3_target_template",
            target_kind="attempt",
            aux_bits=representation.bits["U001"]["enrolment"],
            target_template=representation.templates["U000"],
        )
    aux_bits = representation.bits["U001"]["enrolment"]
    aux_templates = np.tile(
        representation.templates["U001"], (aux_bits.shape[0], 1)
    )
    model = build_scenario_model(
        "S3_target_template",
        target_kind="attempt",
        aux_bits=aux_bits,
        aux_templates=aux_templates,
        target_template=representation.templates["U000"],
    )
    candidates, _ = model.top_candidates(4)
    assert candidates.shape == (4, representation.bits["U000"]["test"].shape[1])


def test_s1_and_s2_require_documented_inputs() -> None:
    representation = make_representation(seed=6)
    aux_bits = representation.bits["U001"]["enrolment"]
    with pytest.raises(ValueError):
        build_scenario_model(
            "S1_public_quantizer",
            target_kind="attempt",
            aux_bits=aux_bits,
        )
    with pytest.raises(ValueError):
        build_scenario_model(
            "S2_task_metadata",
            target_kind="attempt",
            aux_bits=aux_bits,
        )


def test_scenario_metadata_separates_baseline_and_sensitivity() -> None:
    metadata = scenario_metadata()
    by_name = {item["name"]: item for item in metadata}
    assert by_name["S0_aux_only"]["baseline"] is True
    assert by_name["S0_aux_only"]["uses_target_quantizer"] is False
    assert by_name["S0_aux_only"]["uses_target_template"] is False
    for name in ("S1_public_quantizer", "S2_task_metadata", "S3_target_template"):
        assert by_name[name]["baseline"] is False
    assert by_name["S1_public_quantizer"]["uses_target_quantizer"] is True
    assert by_name["S2_task_metadata"]["uses_schema_shrinkage"] is True
    assert by_name["S3_target_template"]["uses_target_template"] is True
    assert set(by_name) == set(SCENARIOS)


def test_schema_group_ids() -> None:
    names = ["H.period", "DD.period.t", "UD.period.t", "H.t", "DD.t.i", "UD.t.i"]
    groups = schema_group_ids(names)
    assert groups.tolist() == [0, 1, 2, 0, 1, 2]
    with pytest.raises(ValueError):
        schema_group_ids(["X.unexpected"])


def test_quantize_with_thresholds_uses_ge_rule() -> None:
    features = np.array([[1.0, 2.0], [3.0, 0.0]])
    thresholds = np.array([2.0, 1.0])
    bits = quantize_with_thresholds(features, thresholds)
    assert bits.tolist() == [[0, 1], [1, 0]]


def test_build_representation_does_not_refit_on_test() -> None:
    rng = np.random.default_rng(7)
    rows = []
    for user in ("U000", "U001"):
        for split, session, count in (("enrolment", 1, 20), ("test", 5, 6)):
            for rep in range(count):
                rows.append(
                    {
                        "subject_pseudonym": user,
                        "split": split,
                        "sessionIndex": session,
                        "rep": rep,
                        "f0": float(rng.normal()),
                        "f1": float(rng.normal()),
                        "f2": float(rng.normal()),
                    }
                )
    df = pd.DataFrame(rows)
    config = {
        "quantizer": {
            "primary": "median_ge_tie1",
            "bit_rule": "ge",
            "majority_tie": 1,
        }
    }
    features = ["f0", "f1", "f2"]
    first = build_representation(df, features, config)
    mutated = df.copy()
    mutated.loc[mutated["split"] == "test", ["f0", "f1", "f2"]] += 500.0
    second = build_representation(mutated, features, config)
    for user in first.users:
        assert np.array_equal(first.thresholds[user], second.thresholds[user])
        assert np.array_equal(first.templates[user], second.templates[user])


def test_fitting_corpus_is_exactly_the_other_users() -> None:
    representation = make_representation(seed=8, n_users=5)
    target = representation.users[2]
    corpus = auxiliary_corpus(representation, target)
    expected = np.vstack(
        [
            representation.bits[user]["enrolment"]
            for user in representation.users
            if user != target
        ]
    )
    assert corpus["bits"].shape == expected.shape
    assert np.array_equal(corpus["bits"], expected)
    assert corpus["users"] == [
        user for user in representation.users if user != target
    ]
