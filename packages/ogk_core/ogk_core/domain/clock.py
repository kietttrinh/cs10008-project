"""Clock port + TrustedTime: monotonic counting, day from server time, anti clock-tampering (F1.5). Owner: SV-Client."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Protocol


class Clock(Protocol):
    def monotonic(self) -> float: ...
    def wall(self) -> datetime: ...


class TrustedTime:
    """'Trusted' time = server time anchor + monotonic time elapsed since the anchor.
    Detects clock tampering when the wall clock drifts from trusted time by more than a threshold."""

    TAMPER_THRESHOLD = 120.0

    def __init__(self, clock: Clock, anchor_server: datetime | None = None) -> None:
        self.clock = clock
        self._anchor_wall = anchor_server or clock.wall()
        self._anchor_mono = clock.monotonic()
        self._high_water = self._anchor_wall
        self._last_server_time: datetime | None = None

    def has_server_time(self) -> bool:
        """True once the server has set the clock at least once (not just the local PC clock)."""
        return self._last_server_time is not None

    def sync(self, server_time: datetime) -> bool:
        """Accept a newer server time. Only the first sync can set the clock back."""
        previous = self._last_server_time
        if previous is not None and server_time <= previous:
            return False
        self._anchor_wall, self._anchor_mono = server_time, self.clock.monotonic()
        if previous is None:
            self._high_water = server_time
        self._last_server_time = server_time
        return True

    def raise_floor(self, t: datetime) -> None:
        """Use saved time as a lower bound until the server sets the clock."""
        if self._last_server_time is not None:
            return
        mono = self.clock.monotonic()
        self._high_water = max(self._now_at(mono), t)
        self._anchor_wall, self._anchor_mono = self._high_water, mono

    def now(self) -> datetime:
        return self._now_at(self.clock.monotonic())

    def _now_at(self, mono: float) -> datetime:
        t = self._anchor_wall + timedelta(seconds=mono - self._anchor_mono)
        self._high_water = max(self._high_water, t)
        return self._high_water

    def skew_seconds(self) -> float:
        return (self.clock.wall() - self.now()).total_seconds()

    def tampered(self) -> bool:
        return abs(self.skew_seconds()) > self.TAMPER_THRESHOLD
