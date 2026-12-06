"""Test-only behavioural authentication pipeline for E9.

The repository had no behavioural capture, feature-extraction, matcher or
fuzzy-extractor implementation. This package supplies the minimum test client
and pipeline needed to evaluate input injection around the frozen E7 proof
backend. It is a research harness, not a production authenticator.
"""

from qpriv_zta.behaviour.events import (
    FEATURE_COUNT,
    FEATURE_NAMES,
    KEY_COUNT,
    RawEvent,
    events_from_features,
    features_from_events,
    validate_capture,
    validate_feature_ranges,
)
from qpriv_zta.behaviour.fuzzy import (
    FuzzyAuthentication,
    FuzzyEnrollment,
    authenticate,
    enroll,
)
from qpriv_zta.behaviour.pipeline import (
    BehaviouralPipeline,
    FreshChallenge,
    PipelineResult,
    fresh_challenge,
)
from qpriv_zta.behaviour.proof_service import ProofService, ProveResult, VerifyResult
from qpriv_zta.behaviour.synthetic import (
    BehaviourConfig,
    PopulationModel,
    TargetProfile,
    behavioral_distance,
    behaviour_config_from_mapping,
    build_population,
    build_target,
    derive_seed,
    genuine_features,
    population_average_features,
    quantize_bits,
    random_features,
    replay_features,
    victim_informed_features,
)

__all__ = [
    "FEATURE_COUNT",
    "FEATURE_NAMES",
    "KEY_COUNT",
    "RawEvent",
    "events_from_features",
    "features_from_events",
    "validate_capture",
    "validate_feature_ranges",
    "FuzzyAuthentication",
    "FuzzyEnrollment",
    "authenticate",
    "enroll",
    "BehaviouralPipeline",
    "FreshChallenge",
    "PipelineResult",
    "fresh_challenge",
    "ProofService",
    "ProveResult",
    "VerifyResult",
    "BehaviourConfig",
    "PopulationModel",
    "TargetProfile",
    "behavioral_distance",
    "behaviour_config_from_mapping",
    "build_population",
    "build_target",
    "derive_seed",
    "genuine_features",
    "population_average_features",
    "quantize_bits",
    "random_features",
    "replay_features",
    "victim_informed_features",
]
