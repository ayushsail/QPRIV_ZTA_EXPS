"""Raw timing events and feature extraction for the E9 test client.

E9 injects at the event boundary: each attempt starts as a sequence of key
down/up timestamps, not as a pre-computed feature vector. The test client then
extracts the frozen 63-dimensional dwell/flight vector used by the behavioural
matcher and fuzzy extractor.

No raw event sequence is written to the results tree. Only aggregate stage
outcomes, scores and generator seeds are retained.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable, Sequence

KEY_COUNT = 32
DWELL_COUNT = KEY_COUNT
FLIGHT_COUNT = KEY_COUNT - 1
FEATURE_COUNT = DWELL_COUNT + FLIGHT_COUNT

FEATURE_NAMES: tuple[str, ...] = tuple(
    [f"dwell_{index:02d}" for index in range(DWELL_COUNT)]
    + [f"flight_{index:02d}" for index in range(FLIGHT_COUNT)]
)


@dataclass(frozen=True)
class RawEvent:
    """One key transition at the client capture boundary."""

    key_index: int
    action: str
    timestamp_ms: float


@dataclass(frozen=True)
class CaptureValidation:
    valid: bool
    detail: str


def events_from_features(
    features: Sequence[float],
    *,
    start_ms: float = 1_000.0,
) -> tuple[RawEvent, ...]:
    """Build a raw down/up event sequence from a 63-value timing vector."""
    if len(features) != FEATURE_COUNT:
        raise ValueError(f"expected {FEATURE_COUNT} features, got {len(features)}")
    values = [float(value) for value in features]
    if any(not math.isfinite(value) for value in values):
        raise ValueError("feature vector contains a non-finite value")
    events: list[RawEvent] = []
    timestamp = float(start_ms)
    for key_index in range(KEY_COUNT):
        dwell = values[key_index]
        if dwell <= 0:
            raise ValueError(f"dwell_{key_index} must be positive")
        events.append(RawEvent(key_index, "down", timestamp))
        timestamp += dwell
        events.append(RawEvent(key_index, "up", timestamp))
        if key_index < FLIGHT_COUNT:
            flight = values[DWELL_COUNT + key_index]
            if flight < 0:
                raise ValueError(f"flight_{key_index} must be non-negative")
            timestamp += flight
    return tuple(events)


def features_from_events(events: Sequence[RawEvent]) -> tuple[float, ...]:
    """Extract the frozen dwell/flight feature vector from raw events."""
    if len(events) != 2 * KEY_COUNT:
        raise ValueError(
            f"expected {2 * KEY_COUNT} events, got {len(events)}"
        )
    dwells: list[float] = []
    flights: list[float] = []
    previous_up: float | None = None
    for key_index in range(KEY_COUNT):
        down = events[2 * key_index]
        up = events[2 * key_index + 1]
        if down.key_index != key_index or down.action != "down":
            raise ValueError(f"event {2 * key_index} is not key-down for key {key_index}")
        if up.key_index != key_index or up.action != "up":
            raise ValueError(f"event {2 * key_index + 1} is not key-up for key {key_index}")
        dwell = float(up.timestamp_ms) - float(down.timestamp_ms)
        if dwell <= 0:
            raise ValueError(f"non-positive dwell for key {key_index}")
        dwells.append(dwell)
        if previous_up is not None:
            flight = float(down.timestamp_ms) - previous_up
            if flight < 0:
                raise ValueError(f"negative flight before key {key_index}")
            flights.append(flight)
        previous_up = float(up.timestamp_ms)
    return tuple(dwells + flights)


def validate_capture(
    events: Sequence[RawEvent],
    *,
    max_duration_ms: float = 60_000.0,
) -> CaptureValidation:
    """Validate event structure, ordering, dwell bounds and total duration."""
    if len(events) != 2 * KEY_COUNT:
        return CaptureValidation(
            False,
            f"expected {2 * KEY_COUNT} events, got {len(events)}",
        )
    previous_time = -math.inf
    for index, event in enumerate(events):
        expected_action = "down" if index % 2 == 0 else "up"
        expected_key = index // 2
        if event.action != expected_action:
            return CaptureValidation(
                False,
                f"event {index} action {event.action!r} != {expected_action!r}",
            )
        if event.key_index != expected_key:
            return CaptureValidation(
                False,
                f"event {index} key {event.key_index} != {expected_key}",
            )
        timestamp = float(event.timestamp_ms)
        if not math.isfinite(timestamp):
            return CaptureValidation(False, f"event {index} timestamp is not finite")
        if timestamp <= previous_time:
            return CaptureValidation(False, f"event {index} timestamp is not increasing")
        previous_time = timestamp
    duration = float(events[-1].timestamp_ms) - float(events[0].timestamp_ms)
    if duration > max_duration_ms:
        return CaptureValidation(
            False, f"sequence duration {duration:.1f} ms exceeds limit"
        )
    try:
        features_from_events(events)
    except ValueError as exc:
        return CaptureValidation(False, str(exc))
    return CaptureValidation(True, "event sequence accepted")


def validate_feature_ranges(
    features: Sequence[float],
    *,
    dwell_min_ms: float,
    dwell_max_ms: float,
    flight_min_ms: float,
    flight_max_ms: float,
) -> tuple[bool, str]:
    """Validate extracted features against the frozen application limits."""
    if len(features) != FEATURE_COUNT:
        return False, f"expected {FEATURE_COUNT} features, got {len(features)}"
    for index, value in enumerate(features):
        number = float(value)
        name = FEATURE_NAMES[index]
        if not math.isfinite(number):
            return False, f"{name} is not finite"
        if index < DWELL_COUNT:
            if not (dwell_min_ms <= number <= dwell_max_ms):
                return False, (
                    f"{name}={number:.3f} outside "
                    f"[{dwell_min_ms}, {dwell_max_ms}] ms"
                )
        else:
            if not (flight_min_ms <= number <= flight_max_ms):
                return False, (
                    f"{name}={number:.3f} outside "
                    f"[{flight_min_ms}, {flight_max_ms}] ms"
                )
    return True, "feature vector accepted"


def clamp_features(
    features: Iterable[float],
    *,
    dwell_min_ms: float,
    dwell_max_ms: float,
    flight_min_ms: float,
    flight_max_ms: float,
) -> tuple[float, ...]:
    """Clip a feature vector into the frozen application limits."""
    values = [float(value) for value in features]
    if len(values) != FEATURE_COUNT:
        raise ValueError(f"expected {FEATURE_COUNT} features, got {len(values)}")
    result: list[float] = []
    for index, value in enumerate(values):
        if index < DWELL_COUNT:
            result.append(min(max(value, dwell_min_ms), dwell_max_ms))
        else:
            result.append(min(max(value, flight_min_ms), flight_max_ms))
    return tuple(result)
