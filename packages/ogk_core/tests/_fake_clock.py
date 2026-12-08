"""Drive core tests without waiting for time to pass or importing the agent."""

from datetime import UTC, datetime, timedelta


class FakeClock:
    """Keep independent wall and monotonic readings so tests can simulate clock edits."""

    def __init__(self, start: datetime | None = None) -> None:
        self.w = start or datetime(2026, 10, 27, 9, tzinfo=UTC)
        self._mono = 0.0

    def wall(self) -> datetime:
        return self.w

    def monotonic(self) -> float:
        return self._mono

    def advance(self, seconds: float) -> None:
        self.w += timedelta(seconds=seconds)
        self._mono += seconds
