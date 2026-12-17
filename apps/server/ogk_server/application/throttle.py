"""Lock for emails that have no usable account, so the lock does not reveal which emails exist.

A real account locks for 15 minutes after 5 wrong passwords (stored in ``parent``). If an email
with no account never locked, an attacker could tell "registered" from "not registered" by
sending 6 attempts. This throttle gives unknown emails (and accounts that may not log in) the same
behaviour, in RAM, keyed by ``email_hash``. Bounded like ``TokenBucketLimiter``: a flood of
distinct emails evicts the oldest entries. Monotonic time; resets on restart (spec T-050 R4).

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from ogk_core.domain.clock import Clock


@dataclass
class _Entry:
    failures: int
    locked_until: float  # monotonic seconds; 0 = not locked


class UnknownAccountThrottle:
    def __init__(self, clock: Clock, max_failures: int, lock_sec: float, max_keys: int = 10_000) -> None:
        self._clock = clock
        self._max_failures = max_failures
        self._lock_sec = lock_sec
        self._max_keys = max_keys
        self._entries: dict[str, _Entry] = {}

    def __len__(self) -> int:
        return len(self._entries)

    def locked_for(self, key: str) -> int:
        """Whole seconds until ``key`` may try again; 0 if it is not locked."""
        entry = self._entries.get(key)
        if entry is None or entry.locked_until == 0:
            return 0
        left = entry.locked_until - self._clock.monotonic()
        if left <= 0:
            del self._entries[key]  # the lock is over: a new count starts
            return 0
        return max(1, math.ceil(left))

    def record_failure(self, key: str) -> None:
        """Count one failure; the ``max_failures``-th locks the key, like ``ParentRepo.record_failure``."""
        self.locked_for(key)  # drops an expired lock first
        entry = self._entries.pop(key, None) or _Entry(0, 0)
        entry.failures += 1
        if entry.failures >= self._max_failures:
            entry.failures, entry.locked_until = 0, self._clock.monotonic() + self._lock_sec
        self._entries[key] = entry  # most recently used last
        while len(self._entries) > self._max_keys:
            del self._entries[next(iter(self._entries))]
