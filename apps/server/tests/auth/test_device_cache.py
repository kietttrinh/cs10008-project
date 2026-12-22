"""DeviceStatusCache: 30 s memory of active devices, on monotonic time, bounded, evicted on revoke.

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from ogk_server.application.ports import DeviceRecord
from ogk_server.auth.device_cache import DeviceStatusCache
from ogk_server.infra.clock import FixedClock


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(datetime(2026, 12, 8, 9, 0, tzinfo=UTC))


def _device(status: str = "active") -> DeviceRecord:
    return DeviceRecord(id=uuid.uuid4(), parent_id=uuid.uuid4(), status=status)


def _put(cache: DeviceStatusCache, device: DeviceRecord) -> None:
    cache.put(device, cache.epoch)


def test_f4_6_cache_returns_a_stored_device_until_the_ttl(clock: FixedClock) -> None:
    cache = DeviceStatusCache(clock, ttl_sec=30)
    device = _device()
    _put(cache, device)
    clock.advance(timedelta(seconds=29))
    assert cache.get(device.id) == device
    clock.advance(timedelta(seconds=1))
    assert cache.get(device.id) is None  # expired: the next request reads the table again
    assert len(cache) == 0


def test_f4_6_cache_miss_for_an_unknown_device(clock: FixedClock) -> None:
    assert DeviceStatusCache(clock).get(uuid.uuid4()) is None


def test_f4_6_cache_only_holds_active_devices(clock: FixedClock) -> None:
    """A revoked record must never be served as a pass, even for 30 s."""
    cache = DeviceStatusCache(clock)
    device = _device(status="revoked")
    _put(cache, device)
    assert cache.get(device.id) is None
    assert len(cache) == 0


def test_f4_6_cache_evict_removes_the_device_at_once(clock: FixedClock) -> None:
    cache = DeviceStatusCache(clock)
    kept, revoked = _device(), _device()
    _put(cache, kept)
    _put(cache, revoked)
    cache.evict([revoked.id])
    assert cache.get(revoked.id) is None
    assert cache.get(kept.id) == kept


def test_f4_6_cache_refuses_a_lookup_that_raced_a_revoke(clock: FixedClock) -> None:
    """Lookup reads the DB (device active) → a revoke commits and evicts → lookup stores its result.

    Without the epoch check the stale "active" answer would let the revoked device in for 30 s.
    """
    cache = DeviceStatusCache(clock)
    device = _device()
    epoch = cache.epoch  # taken before the database read
    cache.evict([device.id])  # the revoke commits while the read is in flight
    cache.put(device, epoch)
    assert cache.get(device.id) is None


def test_f4_6_cache_evict_of_nothing_does_not_disturb_lookups(clock: FixedClock) -> None:
    """Every write unit of work evicts on commit; most revoke nothing and must not void lookups."""
    cache = DeviceStatusCache(clock)
    device = _device()
    epoch = cache.epoch
    cache.evict([])
    cache.put(device, epoch)
    assert cache.get(device.id) == device


def test_f4_6_cache_is_bounded(clock: FixedClock) -> None:
    """A burst of distinct devices drops the oldest entry instead of growing memory."""
    cache = DeviceStatusCache(clock, max_keys=2)
    first, second, third = _device(), _device(), _device()
    for device in (first, second, third):
        _put(cache, device)
        clock.advance(timedelta(seconds=1))
    assert len(cache) == 2
    assert cache.get(first.id) is None
    assert cache.get(second.id) == second
    assert cache.get(third.id) == third


def test_f4_6_cache_refresh_restarts_the_ttl_and_the_age(clock: FixedClock) -> None:
    """Storing a device again moves it to the back: it is now the newest, not the first evicted."""
    cache = DeviceStatusCache(clock, ttl_sec=30, max_keys=2)
    first, second, third = _device(), _device(), _device()
    _put(cache, first)
    _put(cache, second)
    clock.advance(timedelta(seconds=20))
    _put(cache, first)
    _put(cache, third)  # full: drops `second`, now the oldest
    assert cache.get(second.id) is None
    clock.advance(timedelta(seconds=20))  # 40 s after the first store, 20 s after the refresh
    assert cache.get(first.id) == first


@pytest.mark.parametrize(("ttl_sec", "max_keys"), [(0, 10), (-1, 10), (30, 0)])
def test_f4_6_cache_rejects_nonsense_limits(clock: FixedClock, ttl_sec: float, max_keys: int) -> None:
    with pytest.raises(ValueError, match="positive"):
        DeviceStatusCache(clock, ttl_sec=ttl_sec, max_keys=max_keys)
