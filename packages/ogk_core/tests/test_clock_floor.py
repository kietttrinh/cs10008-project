"""Check that a saved trusted timestamp protects the clock after reboot."""

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path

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


def test_clock_and_accounting_day_tests_use_only_core_dependencies() -> None:
    for name in ("test_clock_floor.py", "test_screen_time_today_hook.py"):
        source = Path(__file__).with_name(name).read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("ogk_agent"), name
            if isinstance(node, ast.Import):
                assert all(not alias.name.startswith("ogk_agent") for alias in node.names), name
