"""Server adapters for ogk_core's ``Clock`` port (02 §4.6): the real UTC clock and a test clock.

The server's wall time is the trusted time: agents count days by it (``server_time`` in the
enroll and heartbeat replies). Server code takes a ``Clock`` through its constructor and never
calls ``datetime.now()`` itself, so tests can pin time with ``FixedClock``.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta


class SystemClock:
    """The real clock: ``wall()`` is aware UTC, ``monotonic()`` cannot be set back."""

    def monotonic(self) -> float:
        return time.monotonic()

    def wall(self) -> datetime:
        return datetime.now(UTC)


class FixedClock:
    """Test clock: time stands still until ``advance()``; wall and monotonic move together."""

    def __init__(self, start: datetime) -> None:
        if start.utcoffset() is None:
            raise ValueError("FixedClock needs a timezone-aware start")
        self._wall = start.astimezone(UTC)
        self._mono = 0.0

    def monotonic(self) -> float:
        return self._mono

    def wall(self) -> datetime:
        return self._wall

    def advance(self, delta: timedelta) -> None:
        """Move time forward, e.g. ``advance(timedelta(minutes=10))`` to expire a pairing code."""
        if delta < timedelta(0):
            raise ValueError("time never goes backwards")
        self._wall += delta
        self._mono += delta.total_seconds()
