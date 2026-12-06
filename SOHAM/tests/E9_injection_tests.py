"""Pytest coverage for E9 input-injection evaluation.

The suite exercises the event boundary, synthetic data separation, BCH fuzzy
reconstruction, the stage-ordered pipeline, summary/report generation and one
real E7 Groth16 proof round trip. The 500-attempt measurement matrix is run by
``scripts/run_e9.py`` and written to ``results/raw/E9_injection.csv``.
"""

from __future__ import annotations

import dataclasses
import random
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import yaml

from qpriv_zta.behaviour.events import (
    FEATURE_COUNT,
    events_from_features,
    features_from_events,
    validate_capture,
    validate_feature_ranges,
)
from qpriv_zta.behaviour.fuzzy import authenticate, enroll
from qpriv_zta.behaviour.pipeline import (
    FAILURE_BEHAVIOURAL,
    FAILURE_FEATURE,
    FAILURE_PROOF_GENERATION,
    BehaviouralPipeline,
    FreshChallenge,
)
from qpriv_zta.behaviour.proof_service import ProofService
from qpriv_zta.behaviour.synthetic import (
    behaviour_config_from_mapping,
    build_population,
    build_target,
    derive_seed,
    genuine_features,
    quantize_bits,
    victim_informed_features,
)
from qpriv_zta.crypto.commitment import context_tag
from qpriv_zta.experiments.e9 import load_config
from qpriv_zta.experiments.e9_analysis import compute_summary, generate_report
from qpriv_zta.experiments.e9_schema import BENCHMARK_FIELDS
from qpriv_zta.paths import REPO_ROOT

TEST_SEED = 888001


@pytest.fixture(scope="module")
def config():
    return load_config()


@pytest.fixture(scope="module")
def behaviour(config):
    return behaviour_config_from_mapping(config["behaviour"])


@pytest.fixture(scope="module")
def population(behaviour):
    return build_population(
        behaviour,
        TEST_SEED,
        auxiliary_users=int(80),
    )


@pytest.fixture(scope="module")
def profile(population, behaviour):
    return build_target(
        population=population,
        config=behaviour,
        master_seed=TEST_SEED,
        target_index=0,
        leak_samples=10,
        replay_capture_samples=4,
    )


@pytest.fixture(scope="module")
def enrollment(profile):
    return enroll(
        target_id=profile.target_id,
        template_bits=profile.template_bits,
        master_seed=TEST_SEED,
        seed_purpose=profile.target_id,
    )


def test_event_feature_round_trip(profile, behaviour) -> None:
    features = genuine_features(
        profile,
        behaviour,
        derive_seed(TEST_SEED, "round-trip"),
    )
    assert len(features) == FEATURE_COUNT == 63
    events = events_from_features(features)
    assert len(events) == 64
    extracted = features_from_events(events)
    assert extracted == pytest.approx(features, abs=1e-9)
    assert validate_capture(events).valid


def test_capture_rejects_bad_ordering_and_shapes(profile, behaviour) -> None:
    features = genuine_features(profile, behaviour, TEST_SEED)
    events = list(events_from_features(features))
    events[3] = dataclasses.replace(
        events[3], timestamp_ms=events[2].timestamp_ms - 1.0
    )
    assert not validate_capture(events).valid
    assert not validate_capture(events[:10]).valid
    assert not validate_capture([*events, events[-1]]).valid


def test_feature_range_validation_and_rejection(behaviour) -> None:
    valid = (behaviour.dwell_mean_ms,) * 32 + (behaviour.flight_mean_ms,) * 31
    assert validate_feature_ranges(
        valid,
        dwell_min_ms=behaviour.dwell_min_ms,
        dwell_max_ms=behaviour.dwell_max_ms,
        flight_min_ms=behaviour.flight_min_ms,
        flight_max_ms=behaviour.flight_max_ms,
    )[0]
    bad = list(valid)
    bad[0] = behaviour.dwell_max_ms + 1.0
    assert not validate_feature_ranges(
        bad,
        dwell_min_ms=behaviour.dwell_min_ms,
        dwell_max_ms=behaviour.dwell_max_ms,
        flight_min_ms=behaviour.flight_min_ms,
        flight_max_ms=behaviour.flight_max_ms,
    )[0]


def test_seed_streams_are_disjoint(profile) -> None:
    labels = [
        "population",
        "enrollment",
        "validation",
        "victim-leak",
        "replay-capture",
        "baseline-test",
        "challenge",
    ]
    seeds = {label: derive_seed(TEST_SEED, f"{label}:{profile.target_id}") for label in labels}
    assert len(set(seeds.values())) == len(labels)
    assert profile.replay_capture_seeds
    assert len(set(profile.replay_capture_seeds)) == len(profile.replay_capture_seeds)


def test_threshold_uses_validation_distance_formula(profile, behaviour) -> None:
    expected = float(
        np.percentile(profile.validation_distances, behaviour.threshold_percentile)
        * behaviour.threshold_multiplier
    )
    assert profile.behavioral_threshold == pytest.approx(expected, rel=1e-9)
    assert profile.enrollment_samples == behaviour.enrollment_samples
    assert profile.validation_samples == behaviour.validation_samples


def test_victim_informed_sampler_uses_only_declared_leak(profile, behaviour) -> None:
    seed = derive_seed(TEST_SEED, "class-c")
    first = victim_informed_features(
        profile, behaviour, seed, noise_inflation=1.25
    )
    altered = dataclasses.replace(
        profile,
        latent_mean=profile.latent_mean + 100.0,
        enrollment_mean=profile.enrollment_mean + 100.0,
        template_bits=tuple(1 - bit for bit in profile.template_bits),
    )
    second = victim_informed_features(
        altered, behaviour, seed, noise_inflation=1.25
    )
    assert first == second


def test_bch_fuzzy_reconstruction_threshold(profile, enrollment) -> None:
    bits = profile.template_bits
    clean = authenticate(bits=bits, enrollment=enrollment, template_bits=bits)
    assert clean.reconstruction_pass
    assert clean.corrected_errors == 0

    noisy = list(bits)
    for index in range(5):
        noisy[index] ^= 1
    corrected = authenticate(
        bits=tuple(noisy), enrollment=enrollment, template_bits=bits
    )
    assert corrected.reconstruction_pass
    assert corrected.corrected_errors == 5

    destroyed = tuple(1 - bit if index % 2 == 0 else bit for index, bit in enumerate(bits))
    failed = authenticate(bits=destroyed, enrollment=enrollment, template_bits=bits)
    assert not failed.reconstruction_pass

    codeword_tampered = dataclasses.replace(
        enrollment, codeword=tuple(1 - bit for bit in enrollment.codeword)
    )
    codeword_result = authenticate(
        bits=bits, enrollment=codeword_tampered, template_bits=bits
    )
    assert not codeword_result.reconstruction_pass
    assert "differs" in codeword_result.detail


def test_quantization_is_deterministic(profile, behaviour, population) -> None:
    features = genuine_features(
        profile, behaviour, derive_seed(TEST_SEED, "quantization")
    )
    first = quantize_bits(features, population.mean)
    second = quantize_bits(features, population.mean)
    assert first == second
    assert len(first) == 63


@pytest.fixture(scope="module")
def pipeline_without_proof(profile, enrollment, population, behaviour, tmp_path_factory):
    return BehaviouralPipeline(
        config=behaviour,
        profile=profile,
        enrollment=enrollment,
        population_mean=population.mean,
        population_std=population.std,
        proof_service=None,
        temp_root=tmp_path_factory.mktemp("e9-no-proof"),
    )


def _challenge(seed: int, tag_seed: int) -> FreshChallenge:
    rng = random.Random(seed)
    tag_rng = random.Random(tag_seed)
    return FreshChallenge(
        nonce=rng.getrandbits(128),
        session_id=rng.getrandbits(128),
        resource_id=rng.getrandbits(128),
        transcript_hi=rng.getrandbits(128),
        transcript_lo=rng.getrandbits(128),
        epoch=1,
        context_tag_value=tag_rng.getrandbits(128),
    )


def test_pipeline_rejects_random_before_proof(
    behaviour, pipeline_without_proof
) -> None:
    rng = np.random.default_rng(42)
    lower = np.asarray([behaviour.dwell_min_ms] * 32 + [behaviour.flight_min_ms] * 31)
    upper = np.asarray([behaviour.dwell_max_ms] * 32 + [behaviour.flight_max_ms] * 31)
    features = tuple(float(value) for value in rng.uniform(lower, upper))
    result = pipeline_without_proof.run(
        events_from_features(features), _challenge(7, 8)
    )
    assert result.feature_validation_pass
    assert not result.behavioral_accept
    assert result.failure_stage == FAILURE_BEHAVIOURAL
    assert not result.proof_generation_attempted


def test_pipeline_rejects_out_of_range_feature(
    behaviour, pipeline_without_proof
) -> None:
    features = [behaviour.dwell_mean_ms] * 63
    features[0] = behaviour.dwell_max_ms + 10.0
    result = pipeline_without_proof.run(
        events_from_features(features), _challenge(9, 10)
    )
    assert not result.feature_validation_pass
    assert result.failure_stage == FAILURE_FEATURE


def test_pipeline_reports_missing_backend_after_reconstruction(
    profile, behaviour, pipeline_without_proof
) -> None:
    features = genuine_features(
        profile, behaviour, derive_seed(TEST_SEED, "backend-missing")
    )
    result = pipeline_without_proof.run(
        events_from_features(features), _challenge(11, 12)
    )
    assert result.behavioral_accept
    assert result.reconstruction_pass
    assert result.failure_stage == FAILURE_PROOF_GENERATION
    assert "unavailable" in result.proof_generation_detail


def _synthetic_rows() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    plan = {
        "baseline": [1] * 9 + [0],
        "A_random": [0] * 10,
        "B_population_average": [0] * 10,
        "C_victim_informed": [1] * 8 + [0] * 2,
        "D_replayed_genuine": [1] * 10,
    }
    stages = {
        "baseline": ["none"] * 9 + ["behavioral_match"],
        "A_random": ["behavioral_match"] * 10,
        "B_population_average": ["behavioral_match"] * 10,
        "C_victim_informed": ["none"] * 8 + ["behavioral_match"] * 2,
        "D_replayed_genuine": ["none"] * 10,
    }
    for class_id, accepts in plan.items():
        for index, accepted in enumerate(accepts):
            stage = stages[class_id][index]
            rows.append(
                {
                    "run_id": "E9-test",
                    "injection_class": class_id,
                    "target_user_pseudonym": f"target-{index % 2}",
                    "feature_validation_pass": 1,
                    "behavioral_accept": int(stage == "none"),
                    "reconstruction_attempted": int(stage == "none"),
                    "reconstruction_pass": int(stage == "none"),
                    "proof_generation_attempted": int(stage == "none"),
                    "proof_generation_pass": int(stage == "none"),
                    "proof_verification_pass": int(stage == "none"),
                    "policy_accept": accepted,
                    "false_alarm": int(class_id == "baseline" and not accepted),
                    "backend_error": 0,
                    "behavioral_score": 0.2 if accepted else 1.5,
                    "proof_generation_ms": 1000.0 if accepted else None,
                    "proof_verification_ms": 50.0 if accepted else None,
                    "pipeline_ms": 1100.0 if accepted else 5.0,
                    "failure_stage": stage,
                }
            )
    return rows


def test_summary_rates_and_findings(config) -> None:
    rows = _synthetic_rows()
    summary = compute_summary(
        pd.DataFrame(rows),
        false_alarm_limit=float(config["experiment"]["max_false_alarm_rate"]),
    )
    by_class = {
        str(row["injection_class"]): row for row in summary.to_dict("records")
    }
    assert by_class["baseline"]["final_accepts"] == 9
    assert by_class["baseline"]["result"] == "PASS"
    assert by_class["baseline"]["false_alarms"] == 1
    assert by_class["A_random"]["result"] == "PASS"
    assert by_class["B_population_average"]["result"] == "PASS"
    assert by_class["C_victim_informed"]["result"] == "SECURITY_FINDING"
    assert by_class["D_replayed_genuine"]["result"] == "SECURITY_FINDING"
    assert by_class["D_replayed_genuine"]["final_acceptance_rate"] == 1.0
    assert by_class["A_random"]["behavioral_match_pass_rate"] == 0.0


def test_report_generation_from_rows(config, tmp_path: Path) -> None:
    rows = _synthetic_rows()
    summary = compute_summary(pd.DataFrame(rows), false_alarm_limit=0.1)
    manifest = {
        "run_id": "E9-test",
        "status": "COMPLETED",
        "started_at": "2026-12-05T00:00:00Z",
        "completed_at": "2026-12-05T00:01:00Z",
        "duration_seconds": 60.0,
        "master_seed": TEST_SEED,
        "environment": {"os": "test", "cpu": "test", "ram_total_gb": 8},
        "tool_versions": {"node": "22", "snarkjs": "0.7.6"},
        "counts": {"backend_errors": 0},
        "security_checks": {"all_attempts_completed": True},
        "findings": {},
        "design": {
            "target_accounts": 2,
            "trials_per_target_per_class": 5,
            "capture_boundary": "in-process event boundary",
            "trusted_capture_enabled": False,
        },
        "proof_system": {
            "backend": "Groth16",
            "bch_code": "BCH(63,18,21)",
            "bch_correction_capacity": 8,
            "fresh_nonce_per_attempt": True,
            "epoch_bound_by_circuit": False,
        },
        "behaviour": {
            "key_count": 32,
            "feature_count": 63,
            "dwell_min_ms": 35,
            "dwell_max_ms": 400,
            "flight_min_ms": 5,
            "flight_max_ms": 800,
            "validation_samples": 60,
            "threshold_percentile": 95,
            "threshold_multiplier": 1.5,
            "enrollment_samples": 24,
        },
        "limitations": ["synthetic data"],
        "config_sha256": "0" * 64,
        "outputs": {"report": "E9_REPORT.md"},
    }
    report_path = tmp_path / "E9_REPORT.md"
    generate_report(
        rows=rows,
        summary=summary,
        config=config,
        manifest=manifest,
        raw_path=tmp_path / "raw.csv",
        summary_path=tmp_path / "summary.csv",
        figure_path=tmp_path / "figure.png",
        report_path=report_path,
        repo_root=tmp_path,
    )
    text = report_path.read_text(encoding="utf-8")
    assert "Input-injection evaluation" in text
    assert "Class C" in text
    assert "Class D" in text
    assert "Proof generation" in text
    assert "proof freshness" in text.lower()
    assert "secret_hi" not in text
    assert report_path.is_file()


def test_config_rejects_trusted_capture(tmp_path: Path) -> None:
    source = (REPO_ROOT / "configs" / "e9_config.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(source)
    data["experiment"]["trusted_capture_enabled"] = True
    path = tmp_path / "e9_invalid.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ValueError, match="trusted_capture_enabled"):
        load_config(path)


def test_schema_has_unique_stage_fields() -> None:
    assert len(BENCHMARK_FIELDS) == len(set(BENCHMARK_FIELDS))
    for required in (
        "injection_class",
        "attacker_knowledge",
        "feature_validation_pass",
        "behavioral_accept",
        "reconstruction_pass",
        "proof_generation_pass",
        "proof_verification_pass",
        "policy_accept",
        "false_alarm",
        "failure_stage",
    ):
        assert required in BENCHMARK_FIELDS


@pytest.fixture(scope="module")
def proof_service(config):
    paths = {
        "wasm": REPO_ROOT / config["proof"]["wasm"],
        "zkey": REPO_ROOT / config["proof"]["zkey"],
        "vk": REPO_ROOT / config["proof"]["vk"],
    }
    missing = [str(path) for path in paths.values() if not path.is_file()]
    if missing:
        pytest.skip("E7 proving artifacts unavailable: " + ", ".join(missing))
    try:
        service = ProofService(
            REPO_ROOT / config["proof"]["service"],
            wasm=paths["wasm"],
            zkey=paths["zkey"],
            vk=paths["vk"],
            cwd=REPO_ROOT,
            timeout=300.0,
        )
    except Exception as exc:  # pragma: no cover - environment dependent
        pytest.skip(f"snarkjs proof backend unavailable: {exc}")
    try:
        yield service
    finally:
        service.close()


def test_real_e7_proof_end_to_end(
    config, behaviour, population, profile, enrollment, proof_service, tmp_path: Path
) -> None:
    seed = derive_seed(TEST_SEED, "e2e-genuine")
    features = genuine_features(profile, behaviour, seed)
    rng = random.Random(derive_seed(TEST_SEED, "e2e-challenge"))
    nonce = rng.getrandbits(128)
    session_id = rng.getrandbits(128)
    resource_id = rng.getrandbits(128)
    transcript_hi = rng.getrandbits(128)
    transcript_lo = rng.getrandbits(128)
    challenge = FreshChallenge(
        nonce=nonce,
        session_id=session_id,
        resource_id=resource_id,
        transcript_hi=transcript_hi,
        transcript_lo=transcript_lo,
        epoch=1,
        context_tag_value=context_tag(
            commitment_value=enrollment.commitment,
            helper_hash_value=enrollment.helper_hash,
            nonce=nonce,
            session_id=session_id,
            resource_id=resource_id,
            transcript_hi=transcript_hi,
            transcript_lo=transcript_lo,
        ),
    )
    pipeline = BehaviouralPipeline(
        config=behaviour,
        profile=profile,
        enrollment=enrollment,
        population_mean=population.mean,
        population_std=population.std,
        proof_service=proof_service,
        temp_root=tmp_path,
    )
    result = pipeline.run(events_from_features(features), challenge)
    assert result.feature_validation_pass
    assert result.behavioral_accept
    assert result.reconstruction_pass
    assert result.proof_generation_pass, result.proof_generation_detail
    assert result.proof_verification_pass, result.proof_verification_detail
    assert result.policy_accept, result.policy_detail
    assert result.failure_stage == "none"
    assert len(result.public_signals) == 9
    assert result.public_signals[2] == challenge.nonce
