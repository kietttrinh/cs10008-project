"""Frozen copy of the pre-refactor `UsageMeter`, kept as a test oracle. Owner: SV-Client · Task: T-004.

Why this file exists: T-004 rewrites `UsageMeter` into the State pattern but promises that behaviour does not
change. The cheapest honest proof is to keep the OLD class next to the NEW one and feed both the same random
events (see `test_screen_time_states.py`). If their outputs ever differ, the refactor changed behaviour.

Rules for this file:
- Test-only. Nothing in `ogk_core` or the agent may import it.
- Frozen. Do NOT "fix" or tidy the logic below, not even the odd `self._grace_start or mono`; an oracle that
  gets edited stops being an oracle.
- Delete it in the PR of T-024, the task that changes meter behaviour on purpose.

`Phase` and `MeterOutput` are shared with the real module because they are plain data, not logic.
"""

from __future__ import annotations

from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.screen_time import MeterOutput, Phase


class LegacyUsageMeter:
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
