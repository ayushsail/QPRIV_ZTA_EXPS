"""Injectable clock for deterministic freshness tests.

The protocol never calls ``time.time()`` directly inside validation logic.
Tests use :class:`FrozenClock`, so expiry and not-yet-valid cases are exercised
without sleeping and without wall-clock flakiness.
"""

from __future__ import annotations

import time
from typing import Protocol


class Clock(Protocol):
    def now(self) -> int:
        """Return the current time in integer Unix seconds."""


class SystemClock:
    def now(self) -> int:
        return int(time.time())


class FrozenClock:
    """A controllable clock for tests and reproducible runs."""

    __slots__ = ("_now",)

    def __init__(self, now: int = 0) -> None:
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative integer")
        self._now = now

    def now(self) -> int:
        return self._now

    def advance(self, seconds: int) -> int:
        if not isinstance(seconds, int) or isinstance(seconds, bool):
            raise ValueError("seconds must be an integer")
        if seconds < 0:
            raise ValueError("seconds must be non-negative")
        self._now += seconds
        return self._now

    def set(self, now: int) -> None:
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative integer")
        self._now = now
