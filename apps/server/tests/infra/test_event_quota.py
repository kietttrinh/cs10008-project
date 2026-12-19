"""DailyEventQuota: accepted events per device per server day, in RAM (T-040 sec review M1).

Owner: SV-Server · Task: T-040
"""

from __future__ import annotations

import uuid
from datetime import date

from ogk_server.infra.event_quota import DailyEventQuota

DAY = date(2026, 11, 29)


def test_f3_1_quota_starts_open_and_closes_at_the_limit() -> None:
    quota, device = DailyEventQuota(limit=10), uuid.uuid4()
    assert not quota.exhausted(device, DAY)
    quota.add(device, DAY, 9)
    assert not quota.exhausted(device, DAY)
    quota.add(device, DAY, 1)
    assert quota.exhausted(device, DAY)


def test_f3_1_quota_is_per_device() -> None:
    quota, first, second = DailyEventQuota(limit=5), uuid.uuid4(), uuid.uuid4()
    quota.add(first, DAY, 5)
    assert quota.exhausted(first, DAY) and not quota.exhausted(second, DAY)


def test_f3_1_quota_resets_on_a_new_server_day() -> None:
    quota, device = DailyEventQuota(limit=5), uuid.uuid4()
    quota.add(device, DAY, 5)
    tomorrow = date(2026, 11, 30)
    assert not quota.exhausted(device, tomorrow)
    quota.add(device, tomorrow, 2)
    assert not quota.exhausted(device, tomorrow)


def test_f3_1_adding_zero_keeps_no_state() -> None:
    quota = DailyEventQuota(limit=5)
    quota.add(uuid.uuid4(), DAY, 0)
    assert len(quota) == 0


def test_f3_1_quota_table_is_bounded() -> None:
    """A flood of devices cannot grow memory: the oldest entries go first."""
    quota = DailyEventQuota(limit=5, max_keys=3)
    devices = [uuid.uuid4() for _ in range(5)]
    for device in devices:
        quota.add(device, DAY, 1)
    assert len(quota) == 3
    quota.add(devices[-1], DAY, 4)
    assert quota.exhausted(devices[-1], DAY)
