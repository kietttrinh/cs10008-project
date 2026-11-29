"""Exercise an accounting day that advances independently of trusted UTC midnight."""

from datetime import UTC, date, datetime, timedelta

from ogk_agent.platform.fake.clock import FakeClock
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.screen_time import UsageMeter


def test_today_hook_owns_initial_day_and_reset() -> None:
    clock = FakeClock(datetime(2026, 10, 27, 23, 59, 59, tzinfo=UTC))
    accounting_day = date(2026, 10, 27)
    meter = UsageMeter(TrustedTime(clock), 120, today=lambda: accounting_day)
    assert meter.day == accounting_day
    clock.advance(1)
    meter.tick(0, False)
    clock.advance(1)
    meter.tick(0, False)
    assert meter.day == accounting_day
    assert meter.used == 2

    accounting_day += timedelta(days=1)
    clock.advance(1)
    meter.tick(0, False)
    assert meter.day == accounting_day
    assert meter.used == 1


def test_today_hook_initial_day_can_differ_from_utc() -> None:
    clock = FakeClock()
    local_date = clock.wall().date() + timedelta(days=1)
    meter = UsageMeter(TrustedTime(clock), 120, today=lambda: local_date)
    assert meter.day == local_date


def test_default_today_still_follows_trusted_time() -> None:
    clock = FakeClock()
    trusted = TrustedTime(clock)
    meter = UsageMeter(trusted, 120)
    clock.advance(1)
    meter.tick(0, False)
    trusted.sync(trusted.now() + timedelta(days=1))
    meter.tick(301, False)
    assert meter.day == trusted.now().date()
    assert meter.used == 0
