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

    def sync(self, server_time: datetime) -> None:
        self._anchor_wall, self._anchor_mono = server_time, self.clock.monotonic()

    def raise_floor(self, t: datetime) -> None:
        """Start counting from the restored floor so time keeps moving after a reboot."""
        mono = self.clock.monotonic()
        self._high_water = max(self._now_at(mono), t)
        self._anchor_wall, self._anchor_mono = self._high_water, mono

    def now(self) -> datetime:
        return self._now_at(self.clock.monotonic())

    def _now_at(self, mono: float) -> datetime:
        t = self._anchor_wall + timedelta(seconds=mono - self._anchor_mono)
        self._high_water = max(self._high_water, t)  # time never goes backwards
        return self._high_water

    def skew_seconds(self) -> float:
        return (self.clock.wall() - self.now()).total_seconds()

    def tampered(self) -> bool:
        return abs(self.skew_seconds()) > self.TAMPER_THRESHOLD
