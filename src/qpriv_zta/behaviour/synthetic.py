"""Synthetic behavioural model and attack generators for E9.

The model has three layers:

* an auxiliary population used only to estimate population timing statistics;
* synthetic target accounts with latent timing profiles used to build enrolment
  and validation templates;
* held-out test samples generated from separate RNG streams.

The victim-informed attacker sees only a small leaked profile drawn from its
own stream. It never sees enrolment, validation or held-out test samples.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

import numpy as np

from qpriv_zta.behaviour.events import (
    DWELL_COUNT,
    FEATURE_COUNT,
    FLIGHT_COUNT,
    clamp_features,
)


def derive_seed(master_seed: int, purpose: str) -> int:
    """Derive a stable 64-bit seed from a master seed and purpose label."""
    digest = hashlib.sha256(f"{int(master_seed)}|{purpose}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


@dataclass(frozen=True)
class BehaviourConfig:
    key_count: int
    dwell_min_ms: float
    dwell_max_ms: float
    dwell_mean_ms: float
    dwell_between_user_std_ms: float
    dwell_within_user_std_ms: float
    flight_min_ms: float
    flight_max_ms: float
    flight_mean_ms: float
    flight_between_user_std_ms: float
    flight_within_user_std_ms: float
    max_duration_ms: float
    enrollment_samples: int
    validation_samples: int
    threshold_percentile: float
    threshold_multiplier: float

    @property
    def feature_count(self) -> int:
        return 2 * self.key_count - 1

    def base_mean(self) -> np.ndarray:
        return np.asarray(
            [self.dwell_mean_ms] * DWELL_COUNT
            + [self.flight_mean_ms] * FLIGHT_COUNT,
            dtype=float,
        )

    def between_user_std(self) -> np.ndarray:
        return np.asarray(
            [self.dwell_between_user_std_ms] * DWELL_COUNT
            + [self.flight_between_user_std_ms] * FLIGHT_COUNT,
            dtype=float,
        )

    def within_user_std(self) -> np.ndarray:
        return np.asarray(
            [self.dwell_within_user_std_ms] * DWELL_COUNT
            + [self.flight_within_user_std_ms] * FLIGHT_COUNT,
            dtype=float,
        )

    def feature_bounds(self) -> tuple[np.ndarray, np.ndarray]:
        lower = np.asarray(
            [self.dwell_min_ms] * DWELL_COUNT
            + [self.flight_min_ms] * FLIGHT_COUNT,
            dtype=float,
        )
        upper = np.asarray(
            [self.dwell_max_ms] * DWELL_COUNT
            + [self.flight_max_ms] * FLIGHT_COUNT,
            dtype=float,
        )
        return lower, upper

    def clamp(self, values: Sequence[float]) -> tuple[float, ...]:
        return clamp_features(
            values,
            dwell_min_ms=self.dwell_min_ms,
            dwell_max_ms=self.dwell_max_ms,
            flight_min_ms=self.flight_min_ms,
            flight_max_ms=self.flight_max_ms,
        )


def behaviour_config_from_mapping(data: Mapping[str, Any]) -> BehaviourConfig:
    key_count = int(data["key_count"])
    if key_count != 32:
        raise ValueError(
            "E9 freezes key_count=32 so the dwell/flight vector has 63 bits"
        )
    config = BehaviourConfig(
        key_count=key_count,
        dwell_min_ms=float(data["dwell_min_ms"]),
        dwell_max_ms=float(data["dwell_max_ms"]),
        dwell_mean_ms=float(data["dwell_mean_ms"]),
        dwell_between_user_std_ms=float(data["dwell_between_user_std_ms"]),
        dwell_within_user_std_ms=float(data["dwell_within_user_std_ms"]),
        flight_min_ms=float(data["flight_min_ms"]),
        flight_max_ms=float(data["flight_max_ms"]),
        flight_mean_ms=float(data["flight_mean_ms"]),
        flight_between_user_std_ms=float(data["flight_between_user_std_ms"]),
        flight_within_user_std_ms=float(data["flight_within_user_std_ms"]),
        max_duration_ms=float(data["max_duration_ms"]),
        enrollment_samples=int(data["enrollment_samples"]),
        validation_samples=int(data["validation_samples"]),
        threshold_percentile=float(data["threshold_percentile"]),
        threshold_multiplier=float(data["threshold_multiplier"]),
    )
    if config.feature_count != FEATURE_COUNT:
        raise ValueError("synthetic model must produce exactly 63 features")
    if not (0 < config.threshold_percentile < 100):
        raise ValueError("threshold_percentile must be between 0 and 100")
    if config.threshold_multiplier <= 0:
        raise ValueError("threshold_multiplier must be positive")
    return config


@dataclass(frozen=True)
class PopulationModel:
    """Auxiliary population statistics; never contains target test samples."""

    auxiliary_user_means: np.ndarray
    mean: np.ndarray
    std: np.ndarray
    covariance: np.ndarray
    auxiliary_users: int

    def manifest(self) -> dict[str, Any]:
        return {
            "auxiliary_users": self.auxiliary_users,
            "feature_count": int(self.mean.size),
            "mean_range_ms": [
                round(float(np.min(self.mean)), 4),
                round(float(np.max(self.mean)), 4),
            ],
            "between_user_std_range_ms": [
                round(float(np.min(self.std)), 4),
                round(float(np.max(self.std)), 4),
            ],
            "covariance_regularisation": "1e-6 * identity",
        }


def build_population(
    config: BehaviourConfig,
    master_seed: int,
    *,
    auxiliary_users: int,
) -> PopulationModel:
    """Build auxiliary users only; target accounts are generated separately."""
    if auxiliary_users < config.feature_count + 1:
        raise ValueError(
            "auxiliary_users must exceed the feature count for a full-rank "
            "covariance estimate"
        )
    rng = np.random.default_rng(derive_seed(master_seed, "population"))
    base = config.base_mean()
    between = config.between_user_std()
    lower, upper = config.feature_bounds()
    means = rng.normal(
        loc=base,
        scale=between,
        size=(auxiliary_users, config.feature_count),
    )
    margin = config.within_user_std() * 2.0
    means = np.clip(means, lower + margin, upper - margin)
    mean = np.mean(means, axis=0)
    std = np.std(means, axis=0, ddof=1)
    std = np.maximum(std, 1.0)
    covariance = np.cov(means, rowvar=False, ddof=1)
    covariance = np.atleast_2d(covariance) + np.eye(config.feature_count) * 1e-6
    return PopulationModel(
        auxiliary_user_means=means,
        mean=mean,
        std=std,
        covariance=covariance,
        auxiliary_users=auxiliary_users,
    )


@dataclass(frozen=True)
class TargetProfile:
    target_id: str
    latent_mean: np.ndarray
    enrollment_mean: np.ndarray
    template_bits: tuple[int, ...]
    behavioral_threshold: float
    validation_distances: tuple[float, ...]
    enrollment_samples: int
    validation_samples: int
    leak_mean: np.ndarray
    leak_std: np.ndarray
    leak_sample_count: int
    replay_capture: tuple[tuple[float, ...], ...]
    replay_capture_seeds: tuple[int, ...]

    def manifest(self) -> dict[str, Any]:
        return {
            "target_user_pseudonym": self.target_id,
            "behavioral_threshold": round(self.behavioral_threshold, 6),
            "template_bit_count": len(self.template_bits),
            "template_bit_weight": int(sum(self.template_bits)),
            "enrollment_samples": self.enrollment_samples,
            "validation_samples": self.validation_samples,
            "leak_sample_count": self.leak_sample_count,
            "replay_capture_samples": len(self.replay_capture),
            "validation_distance_median": round(
                float(np.median(self.validation_distances)), 6
            ),
            "validation_distance_p95": round(
                float(np.percentile(self.validation_distances, 95)), 6
            ),
        }


def _genuine_samples(
    latent_mean: np.ndarray,
    config: BehaviourConfig,
    rng: np.random.Generator,
    count: int,
) -> np.ndarray:
    samples = rng.normal(
        loc=latent_mean,
        scale=config.within_user_std(),
        size=(count, config.feature_count),
    )
    lower, upper = config.feature_bounds()
    return np.clip(samples, lower, upper)


def behavioral_distance(
    features: Sequence[float],
    enrollment_mean: np.ndarray,
    population_std: np.ndarray,
) -> float:
    """Standardised RMS distance from the enrolled timing template."""
    values = np.asarray(features, dtype=float)
    z = (values - enrollment_mean) / population_std
    return float(math.sqrt(float(np.mean(z * z))))


def quantize_bits(
    features: Sequence[float],
    population_mean: np.ndarray,
) -> tuple[int, ...]:
    """Quantize each timing feature to one bit against population baseline."""
    values = np.asarray(features, dtype=float)
    return tuple(int(bit) for bit in (values > population_mean))


def build_target(
    *,
    population: PopulationModel,
    config: BehaviourConfig,
    master_seed: int,
    target_index: int,
    leak_samples: int,
    replay_capture_samples: int,
) -> TargetProfile:
    """Create one synthetic account with disjoint data-generation streams."""
    target_id = f"synthetic-target-{target_index + 1:02d}"
    target_rng = np.random.default_rng(
        derive_seed(master_seed, f"target-latent:{target_id}")
    )
    signs = target_rng.choice(np.asarray([-1.0, 1.0]), size=config.feature_count)
    magnitudes = target_rng.uniform(0.8, 1.8, size=config.feature_count)
    offsets = signs * magnitudes * population.std
    latent_mean = population.mean + offsets
    lower, upper = config.feature_bounds()
    latent_mean = np.clip(latent_mean, lower + 1.0, upper - 1.0)

    enrollment_rng = np.random.default_rng(
        derive_seed(master_seed, f"enrollment:{target_id}")
    )
    enrollment = _genuine_samples(
        latent_mean, config, enrollment_rng, config.enrollment_samples
    )
    enrollment_mean = np.mean(enrollment, axis=0)

    validation_rng = np.random.default_rng(
        derive_seed(master_seed, f"validation:{target_id}")
    )
    validation = _genuine_samples(
        latent_mean, config, validation_rng, config.validation_samples
    )
    distances = [
        behavioral_distance(row, enrollment_mean, population.std)
        for row in validation
    ]
    threshold = (
        float(np.percentile(distances, config.threshold_percentile))
        * config.threshold_multiplier
    )

    leak_rng = np.random.default_rng(
        derive_seed(master_seed, f"victim-leak:{target_id}")
    )
    leak = _genuine_samples(latent_mean, config, leak_rng, leak_samples)
    leak_mean = np.mean(leak, axis=0)
    leak_std = np.std(leak, axis=0, ddof=1)
    leak_std = np.maximum(leak_std, 1e-3)

    capture_seeds = tuple(
        derive_seed(master_seed, f"replay-capture:{target_id}:{index}")
        for index in range(replay_capture_samples)
    )
    capture_rows = []
    for capture_seed in capture_seeds:
        capture_rng = np.random.default_rng(capture_seed)
        capture_rows.append(
            _genuine_samples(latent_mean, config, capture_rng, 1)[0]
        )
    capture_features = tuple(
        tuple(float(value) for value in row) for row in capture_rows
    )

    template_bits = quantize_bits(enrollment_mean, population.mean)
    return TargetProfile(
        target_id=target_id,
        latent_mean=latent_mean,
        enrollment_mean=enrollment_mean,
        template_bits=template_bits,
        behavioral_threshold=threshold,
        validation_distances=tuple(float(value) for value in distances),
        enrollment_samples=config.enrollment_samples,
        validation_samples=config.validation_samples,
        leak_mean=leak_mean,
        leak_std=leak_std,
        leak_sample_count=leak_samples,
        replay_capture=capture_features,
        replay_capture_seeds=capture_seeds,
    )


def _fit_bounds(
    values: np.ndarray,
    config: BehaviourConfig,
    rng: np.random.Generator,
    *,
    attempts: int = 25,
) -> tuple[float, ...]:
    lower, upper = config.feature_bounds()
    candidate = np.asarray(values, dtype=float)
    for _ in range(attempts):
        if np.all(candidate >= lower) and np.all(candidate <= upper):
            return tuple(float(value) for value in candidate)
        candidate = rng.normal(
            loc=config.base_mean(), scale=config.between_user_std()
        )
    return config.clamp(candidate)


def random_features(
    config: BehaviourConfig,
    seed: int,
) -> tuple[float, ...]:
    """Case A: uniform syntactically valid timings within accepted limits."""
    rng = np.random.default_rng(seed)
    lower, upper = config.feature_bounds()
    values = rng.uniform(lower, upper)
    return tuple(float(value) for value in values)


def population_average_features(
    population: PopulationModel,
    config: BehaviourConfig,
    seed: int,
) -> tuple[float, ...]:
    """Case B: sample from auxiliary population mean and covariance."""
    rng = np.random.default_rng(seed)
    values = rng.multivariate_normal(
        population.mean, population.covariance, check_valid="raise"
    )
    return _fit_bounds(values, config, rng)


def victim_informed_features(
    profile: TargetProfile,
    config: BehaviourConfig,
    seed: int,
    *,
    noise_inflation: float,
) -> tuple[float, ...]:
    """Case C: sample from a limited leaked profile, never from test samples."""
    rng = np.random.default_rng(seed)
    values = rng.normal(
        loc=profile.leak_mean,
        scale=profile.leak_std * noise_inflation,
        size=config.feature_count,
    )
    return config.clamp(values)


def genuine_features(
    profile: TargetProfile,
    config: BehaviourConfig,
    seed: int,
) -> tuple[float, ...]:
    """Held-out genuine sample; never used for attacker training or thresholding."""
    rng = np.random.default_rng(seed)
    values = rng.normal(
        loc=profile.latent_mean,
        scale=config.within_user_std(),
        size=config.feature_count,
    )
    return config.clamp(values)


def replay_features(
    profile: TargetProfile,
    trial_index: int,
) -> tuple[float, ...]:
    """Case D: cycle through previously captured genuine event sequences."""
    return tuple(profile.replay_capture[trial_index % len(profile.replay_capture)])
