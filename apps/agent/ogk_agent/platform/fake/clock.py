"""FakeClock for tests: advance time at will, simulate clock changes. Owner: SV-Client"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta


class FakeClock:
    def __init__(self, start: datetime | None = None) -> None:
        self.m = 1000.0
        self.w = start or datetime(2026, 10, 27, 9, 0, tzinfo=UTC)

    def monotonic(self) -> float:
        return self.m

    def wall(self) -> datetime:
        return self.w

    def advance(self, seconds: float) -> None:
        self.m += seconds
        self.w += timedelta(seconds=seconds)
