"""SystemClock: the real implementation of the `Clock` port (its fake is `fake/clock.py`).

Two different clocks, on purpose:
- `monotonic()` comes from `time.monotonic()`. It only moves forward and the child
  cannot change it, so ALL time counting (screen time, timeouts) uses it.
- `wall()` is the operating system's calendar clock in UTC. The child CAN change it,
  so it is never used for counting elapsed time. `TrustedTime` compares it with its
  own time to detect tampering (F1.5), but it also takes its STARTING point from this
  clock: a clock moved forward before the agent starts stays in effect, and the first
  server contact does not pull it back yet (known gap, docs/specs/T-013.md section 8b).
  This adapter is the single place that reads it.

It is plain Python (no Windows API), so it lives in `platform/` next to the fakes and
works on every OS.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import time
from datetime import UTC, datetime


class SystemClock:
    """Clock port backed by the operating system.

    Owner: SV-Client · Task: T-013
    """

    def monotonic(self) -> float:
        return time.monotonic()

    def wall(self) -> datetime:
        # Always timezone-aware UTC: comparing a naive local time with server time
        # would be wrong by the UTC offset (7 hours in Vietnam).
        return datetime.now(UTC)
