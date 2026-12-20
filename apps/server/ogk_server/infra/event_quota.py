"""Daily cap on accepted usage events per device (T-040, security review M1).

The token bucket bounds how often a device may upload, not how much it stores: 500 fresh ``eid``s
every 6 s is ≈ 7 M rows a day, enough for one stolen device token to fill the disk that every
family on the organisation's server shares. A correct agent sends ≈ 300 events a day, so the cap
(``DAILY_EVENT_QUOTA``, ≈ 200× that) never touches it.

Counted per server day (UTC), from trusted server time. State lives in RAM, per process, like the
token buckets: a restart forgets the counts, which only lets an abuser start over once; the
single Uvicorn worker of 02 §1 sees every request. The table is bounded (``max_keys``, oldest out).
``reserve`` checks and counts in one synchronous step (no ``await`` inside, one event loop), so
concurrent batches can never overshoot the cap; a batch gives back what it did not store with
``release``. The cap is also ≥ the agent's outbox (50 000 rows), so a full backlog drains in one day.

Owner: SV-Server · Task: T-040
"""

from __future__ import annotations

import uuid
from datetime import date

DAILY_EVENT_QUOTA = 60_000


class DailyEventQuota:
    """Implements ``application.ports.EventQuota``."""

    def __init__(self, limit: int = DAILY_EVENT_QUOTA, max_keys: int = 10_000) -> None:
        self._limit = limit
        self._max_keys = max_keys
        self._counts: dict[uuid.UUID, tuple[date, int]] = {}

    def __len__(self) -> int:
        return len(self._counts)

    def reserve(self, device_id: uuid.UUID, day: date, count: int) -> bool:
        """Count ``count`` events if they fit under the limit; False (nothing counted) otherwise."""
        if count <= 0:
            return True
        used = self._used(device_id, day)
        if used + count > self._limit:
            return False
        self._set(device_id, day, used + count)
        return True

    def release(self, device_id: uuid.UUID, day: date, count: int) -> None:
        """Give back ``count`` reserved events that were not stored (duplicates, a failed write)."""
        if count <= 0:
            return
        used = self._used(device_id, day)
        if used:
            self._set(device_id, day, max(0, used - count))

    def _set(self, device_id: uuid.UUID, day: date, used: int) -> None:
        self._counts.pop(device_id, None)  # re-inserted last: the dict stays oldest-first
        self._counts[device_id] = (day, used)
        while len(self._counts) > self._max_keys:
            del self._counts[next(iter(self._counts))]

    def _used(self, device_id: uuid.UUID, day: date) -> int:
        entry = self._counts.get(device_id)
        return entry[1] if entry is not None and entry[0] == day else 0
