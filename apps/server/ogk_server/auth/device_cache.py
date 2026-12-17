"""Short memory of active devices, so a heartbeat does not read the ``device`` table (04 §5.3).

``current_device`` asks the cache first; on a miss it reads the database and stores the answer
for ``ttl_sec`` seconds. Only ``active`` devices are stored: a revoked one is never a pass.
Revocation does not wait for the TTL: the write unit of work calls ``evict`` right after a commit
that revoked a device, so the next request is refused. The TTL is only a fallback.

A lookup races a revoke when the revoke commits while the lookup's database read is in flight;
the lookup would then store a stale "active". ``epoch`` closes that gap: take it before the read,
pass it to ``put``, and ``put`` refuses if any device was evicted since.

Time is the injected clock's *monotonic* time, so changing the system clock cannot extend an entry.
No lock: it runs on the event loop only. State is per process, which is correct only for the
single Uvicorn worker of 02 §2; several workers would each need to hear about a revoke, so the
cache would have to move to the database or a shared store.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable

from ogk_core.domain.clock import Clock

from ogk_server.application.ports import DeviceRecord


class DeviceStatusCache:
    def __init__(self, clock: Clock, *, ttl_sec: float = 30.0, max_keys: int = 10_000) -> None:
        if ttl_sec <= 0 or max_keys <= 0:
            raise ValueError("ttl_sec and max_keys must be positive")
        self._clock = clock
        self._ttl = ttl_sec
        self._max_keys = max_keys
        self._entries: dict[uuid.UUID, tuple[DeviceRecord, float]] = {}  # insertion order = age
        self._epoch = 0

    def __len__(self) -> int:
        return len(self._entries)

    @property
    def epoch(self) -> int:
        """Changes on every eviction; read it before a database lookup and give it to ``put``."""
        return self._epoch

    def get(self, device_id: uuid.UUID) -> DeviceRecord | None:
        """The cached active device, or None (unknown or expired: read the database)."""
        entry = self._entries.get(device_id)
        if entry is None:
            return None
        device, expires = entry
        if self._clock.monotonic() >= expires:
            del self._entries[device_id]
            return None
        return device

    def put(self, device: DeviceRecord, epoch: int) -> None:
        """Remember an active device, unless a revoke happened since ``epoch`` was read."""
        if device.status != "active" or epoch != self._epoch:
            return
        self._entries.pop(device.id, None)  # re-insert at the back: newest again
        if len(self._entries) >= self._max_keys:
            del self._entries[next(iter(self._entries))]  # same TTL for all: oldest expires first
        self._entries[device.id] = (device, self._clock.monotonic() + self._ttl)

    def evict(self, device_ids: Iterable[uuid.UUID]) -> None:
        """Forget revoked devices now. Called after the commit, so a rolled-back revoke keeps them."""
        evicted = False
        for device_id in device_ids:
            self._entries.pop(device_id, None)
            evicted = True
        if evicted:
            self._epoch += 1
