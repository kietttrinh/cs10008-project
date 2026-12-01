"""Check that a saved trusted timestamp protects the clock after reboot."""

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from ogk_core.domain.clock import TrustedTime
from ogk_core.domain.schedule import Schedule

from ._fake_clock import FakeClock


def test_raise_floor_after_wall_clock_moved_back_three_hours() -> None:
    saved = datetime(2026, 10, 27, 21, 59, tzinfo=UTC)
    clock = FakeClock(saved - timedelta(hours=3))
    trusted = TrustedTime(clock)
    trusted.raise_floor(saved)
    schedule = Schedule.all_open().with_slot(saved.weekday(), 44, False)

    assert trusted.now() == saved
    assert schedule.is_open_at(trusted.now())
    clock.advance(120)
    assert trusted.now() == datetime(2026, 10, 27, 22, 1, tzinfo=UTC)
    assert not schedule.is_open_at(trusted.now())
    assert trusted.tampered()


def test_raise_floor_never_lowers_trusted_time() -> None:
    clock = FakeClock()
    trusted = TrustedTime(clock)
    floor = trusted.now() + timedelta(seconds=5)
    trusted.raise_floor(floor)
    clock.advance(10)
    trusted.raise_floor(floor - timedelta(hours=3))
    assert trusted.now() == floor + timedelta(seconds=10)


def test_first_sync_can_lower_the_constructor_anchor() -> None:
    clock = FakeClock()
    server_time = clock.wall()
    trusted = TrustedTime(clock, anchor_server=server_time + timedelta(hours=12))

    trusted.sync(server_time)

    assert trusted.now() == server_time


def test_sync_can_lower_a_restored_floor_and_keeps_counting() -> None:
    clock = FakeClock()
    server_time = clock.wall()
    trusted = TrustedTime(clock)
    trusted.raise_floor(server_time + timedelta(hours=12))

    trusted.sync(server_time)
    clock.advance(10)
    assert trusted.now() == server_time + timedelta(seconds=10)
    clock.advance(-1)
    assert trusted.now() == server_time + timedelta(seconds=10)


@pytest.mark.parametrize("seconds_older", [0, 60])
def test_sync_rejects_older_and_equal_server_times(seconds_older: int) -> None:
    clock = FakeClock()
    first_contact = clock.wall()
    trusted = TrustedTime(clock)
    trusted.sync(first_contact)
    clock.advance(10)
    accepted = trusted.sync(first_contact - timedelta(seconds=seconds_older))
    clock.advance(1)
    assert trusted.now() == first_contact + timedelta(seconds=11)
    assert accepted is False


def test_later_delayed_sync_keeps_trusted_time_at_its_high_water_mark() -> None:
    clock = FakeClock()
    first_contact = clock.wall()
    trusted = TrustedTime(clock)
    trusted.sync(first_contact)
    clock.advance(10)
    before_sync = trusted.now()

    accepted = trusted.sync(first_contact + timedelta(seconds=5))
    assert trusted.now() == before_sync
    assert accepted is True
    clock.advance(6)
    assert trusted.now() == before_sync + timedelta(seconds=1)


def test_raise_floor_ignores_saved_time_after_first_sync() -> None:
    clock = FakeClock()
    server_time = clock.wall()
    trusted = TrustedTime(clock)
    trusted.sync(server_time)

    trusted.raise_floor(server_time + timedelta(days=1))
    clock.advance(1)
    assert trusted.now() == server_time + timedelta(seconds=1)


def test_clock_and_accounting_day_tests_use_only_core_dependencies() -> None:
    for name in ("test_clock_floor.py", "test_screen_time_today_hook.py"):
        source = Path(__file__).with_name(name).read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("ogk_agent"), name
            if isinstance(node, ast.Import):
                assert all(not alias.name.startswith("ogk_agent") for alias in node.names), name
