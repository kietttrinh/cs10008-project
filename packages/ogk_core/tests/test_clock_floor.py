"""Check that a saved trusted timestamp protects the clock after reboot."""

from datetime import timedelta

from ogk_agent.platform.fake.clock import FakeClock
from ogk_core.domain.clock import TrustedTime


def test_raise_floor_after_wall_clock_moved_back_three_hours() -> None:
    clock = FakeClock()
    saved = clock.wall()
    clock.w -= timedelta(hours=3)
    trusted = TrustedTime(clock)
    trusted.raise_floor(saved)
    clock.advance(30)
    assert trusted.now() >= saved
    assert trusted.tampered()


def test_raise_floor_never_lowers_trusted_time() -> None:
    clock = FakeClock()
    trusted = TrustedTime(clock)
    floor = trusted.now() + timedelta(seconds=5)
    trusted.raise_floor(floor)
    trusted.raise_floor(floor - timedelta(hours=3))
    assert trusted.now() == floor
    clock.advance(10)
    assert trusted.now() == floor + timedelta(seconds=5)
