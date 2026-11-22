"""Usage-time meter (F1.1, F1.3, F1.4). Owner: SV-Client.

TODO(T-013): split each Phase into a SessionState class (State pattern) as in docs/02 §4.2.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from ogk_core.domain.clock import TrustedTime


class Phase(StrEnum):
    IDLE = "IDLE"
    ACTIVE = "ACTIVE"
    WARNING = "WARNING"
    GRACE = "GRACE"
    LOCKED = "LOCKED"


@dataclass
class MeterOutput:
    warnings: list[int] = field(default_factory=list)  # minutes left: 10, 5, 1
    lock: bool = False
    phase: Phase = Phase.IDLE


class UsageMeter:
    IDLE_LIMIT = 300
    GRACE = 60
    WARN_AT = (10, 5, 1)

    def __init__(self, tt: TrustedTime, quota_sec: int) -> None:
        self.tt, self.quota = tt, quota_sec
        self.used = 0.0
        self.phase = Phase.IDLE
        self._last_mono = tt.clock.monotonic()
        self._grace_start: float | None = None
        self._warned: set[int] = set()
        self.day = tt.now().date()

    def remaining(self) -> float:
        return max(0.0, self.quota - self.used)

    def add_minutes(self, m: int) -> None:
        self.quota += m * 60
        if self.phase in (Phase.GRACE, Phase.LOCKED):
            self.phase, self._grace_start = Phase.ACTIVE, None
        self._warned = {w for w in self._warned if w * 60 >= self.remaining()}

    def tick(self, idle_sec: float, session_locked: bool) -> MeterOutput:
        out = MeterOutput()
        mono = self.tt.clock.monotonic()
        dt = max(0.0, min(mono - self._last_mono, 5.0))  # sleep/hang: never credit more than 5 s
        self._last_mono = mono
        today = self.tt.now().date()
        if today != self.day:  # new day according to TRUSTED time
            self.day, self.used, self._warned = today, 0.0, set()
            if self.phase in (Phase.GRACE, Phase.LOCKED):
                self.phase = Phase.IDLE
        if self.phase == Phase.LOCKED:
            out.phase, out.lock = self.phase, True
            return out
        if self.phase == Phase.GRACE:
            if mono - (self._grace_start or mono) >= self.GRACE:
                self.phase = Phase.LOCKED
                out.lock = True
            out.phase = self.phase
            return out
        active = (not session_locked) and idle_sec < self.IDLE_LIMIT
        if active:
            self.used += dt
            self.phase = Phase.ACTIVE
            for w in self.WARN_AT:
                if self.remaining() <= w * 60 and w not in self._warned and self.remaining() > 0:
                    self._warned.add(w)
                    out.warnings.append(w)
                    self.phase = Phase.WARNING
            if self.remaining() <= 0:
                self.phase, self._grace_start = Phase.GRACE, mono
        else:
            self.phase = Phase.IDLE
        out.phase = self.phase
        return out
