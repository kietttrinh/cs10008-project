"""DailyEventQuota: events per device per server day, in RAM (T-040 sec review M1).

Owner: SV-Server · Task: T-040
"""

from __future__ import annotations

import uuid
from datetime import date

from ogk_server.infra.event_quota import DailyEventQuota

DAY = date(2026, 11, 29)


def test_f3_1_quota_reserves_up_to_the_limit_and_no_further() -> None:
    quota, device = DailyEventQuota(limit=10), uuid.uuid4()
    assert quota.reserve(device, DAY, 9)
    assert not quota.reserve(device, DAY, 2)  # all or nothing: nothing counted
    assert quota.reserve(device, DAY, 1)
    assert not quota.reserve(device, DAY, 1)


def test_f3_1_quota_cannot_be_overshot_by_concurrent_batches() -> None:
    """Ten batches of 500 against a cap of 1 200: exactly two fit, never 5 000 rows over."""
    quota, device = DailyEventQuota(limit=1_200), uuid.uuid4()
    assert sum(quota.reserve(device, DAY, 500) for _ in range(10)) == 2


def test_f3_1_release_gives_back_what_was_not_stored() -> None:
    quota, device = DailyEventQuota(limit=5), uuid.uuid4()
    assert quota.reserve(device, DAY, 5)
    quota.release(device, DAY, 3)
    assert quota.reserve(device, DAY, 3)
    assert not quota.reserve(device, DAY, 1)
    quota.release(device, DAY, 99)  # never below zero
    assert quota.reserve(device, DAY, 5)


def test_f3_1_quota_is_per_device() -> None:
    quota, first, second = DailyEventQuota(limit=5), uuid.uuid4(), uuid.uuid4()
    assert quota.reserve(first, DAY, 5)
    assert not quota.reserve(first, DAY, 1) and quota.reserve(second, DAY, 1)


def test_f3_1_quota_resets_on_a_new_server_day() -> None:
    quota, device = DailyEventQuota(limit=5), uuid.uuid4()
    assert quota.reserve(device, DAY, 5)
    tomorrow = date(2026, 11, 30)
    assert quota.reserve(device, tomorrow, 5)
    quota.release(device, DAY, 5)  # a late release of yesterday never touches today
    assert not quota.reserve(device, tomorrow, 1)


def test_f3_1_reserving_zero_keeps_no_state() -> None:
    quota = DailyEventQuota(limit=5)
    assert quota.reserve(uuid.uuid4(), DAY, 0)
    assert len(quota) == 0


def test_f3_1_quota_table_is_bounded() -> None:
    """A flood of devices cannot grow memory: the oldest entries go first."""
    quota = DailyEventQuota(limit=5, max_keys=3)
    devices = [uuid.uuid4() for _ in range(5)]
    for device in devices:
        assert quota.reserve(device, DAY, 1)
    assert len(quota) == 3
    assert quota.reserve(devices[-1], DAY, 4)
    assert not quota.reserve(devices[-1], DAY, 1)
