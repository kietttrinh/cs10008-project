"""Token bucket per IP/device.

``capacity`` requests are allowed in a burst; one token comes back every ``period_sec / capacity``
seconds. Time is the injected clock's *monotonic* time, so changing the system clock can neither
refill a bucket nor lock a client out. Refused requests do not consume anything, so hammering does
not push the next allowed request further away. A bucket that is full again is forgotten (it acts
like no bucket), so a key stays in RAM at most ``period_sec`` after its last request, checked at the
next request. The table is also bounded (``max_keys``): a flood of distinct addresses evicts
idle/old buckets instead of growing memory.

State lives in RAM, per process: correct for the single Uvicorn worker of 02 §1; resets on restart.
The buckets and the route class that applies them before the body is read: ``api/limits.py``.

Owner: SV-Server · Task: T-011 (bucket), T-050 (middleware)
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from ogk_core.domain.clock import Clock

_EPSILON = 1e-9  # float refill arithmetic: 12 × (5/60) must count as one whole token


@dataclass
class _Bucket:
    tokens: float
    at: float  # monotonic seconds of the last update


class TokenBucketLimiter:
    def __init__(self, capacity: int, period_sec: float, clock: Clock, max_keys: int = 10_000) -> None:
        self._capacity = capacity
        self._rate = capacity / period_sec  # tokens per second
        self._clock = clock
        self._max_keys = max_keys
        self._buckets: dict[str, _Bucket] = {}

    def __len__(self) -> int:
        return len(self._buckets)

    def acquire(self, key: str) -> int:
        """0 if allowed (one token taken); otherwise whole seconds to wait (for ``Retry-After``)."""
        now = self._clock.monotonic()
        bucket = self._buckets.pop(key, None)  # re-inserted below: the dict stays in LRU order
        tokens = (
            self._capacity if bucket is None else min(self._capacity, bucket.tokens + (now - bucket.at) * self._rate)
        )
        allowed = tokens >= 1 - _EPSILON
        self._buckets[key] = _Bucket(tokens - 1 if allowed else tokens, now)
        self._forget_refilled(now)
        self._evict_if_full(now)
        return 0 if allowed else max(1, math.ceil((1 - tokens) / self._rate - _EPSILON))

    def _forget_refilled(self, now: float) -> None:
        """Drop buckets that are full again, oldest first (the dict is in last-use order).

        A full bucket allows exactly what a missing one does, so forgetting it changes nothing, and
        a key (an IP, a session hash) stays in RAM at most ``period_sec`` after its last request
        (PRIVACY §2). Stops at the first bucket still refilling: amortised O(1) per request.
        """
        while self._buckets:
            key, bucket = next(iter(self._buckets.items()))
            if bucket.tokens + (now - bucket.at) * self._rate < self._capacity - _EPSILON:
                return
            del self._buckets[key]

    def _evict_if_full(self, now: float) -> None:
        if len(self._buckets) <= self._max_keys:
            return
        for key in [k for k, b in self._buckets.items() if b.tokens + (now - b.at) * self._rate >= self._capacity]:
            del self._buckets[key]  # full again: forgetting it changes nothing
        while len(self._buckets) > self._max_keys:
            del self._buckets[next(iter(self._buckets))]  # least recently used
