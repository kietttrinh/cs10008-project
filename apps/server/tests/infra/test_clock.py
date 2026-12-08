"""Server clocks: the real UTC clock and the test clock both fit ogk_core's Clock port.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone

import pytest
from ogk_core.domain.clock import Clock, TrustedTime
from ogk_server.infra.clock import FixedClock, SystemClock

START = datetime(2026, 11, 29, 9, 15, 2, tzinfo=UTC)


# --- SystemClock -----------------------------------------------------------------------------


def test_system_clock_wall_is_utc() -> None:
    """The server's wall time is the trusted time agents sync to: it must always carry UTC."""
    now = SystemClock().wall()
    assert now.utcoffset() == timedelta(0)


def test_system_clock_monotonic_never_goes_back() -> None:
    clock = SystemClock()
    first = clock.monotonic()
    assert clock.monotonic() >= first


# --- FixedClock ------------------------------------------------------------------------------


def test_fixed_clock_stands_still_until_advanced() -> None:
    clock = FixedClock(START)
    assert clock.wall() == START
    assert clock.wall() == START
    assert clock.monotonic() == clock.monotonic()


def test_fixed_clock_advance_moves_wall_and_monotonic_together() -> None:
    clock = FixedClock(START)
    mono_before = clock.monotonic()
    clock.advance(timedelta(minutes=10))
    assert clock.wall() == START + timedelta(minutes=10)
    assert clock.monotonic() == mono_before + 600


def test_fixed_clock_returns_utc_for_any_aware_start() -> None:
    """A start given in Vietnam time (UTC+7) is the same instant, reported in UTC."""
    clock = FixedClock(datetime(2026, 11, 29, 16, 15, 2, tzinfo=timezone(timedelta(hours=7))))
    assert clock.wall() == START
    assert clock.wall().utcoffset() == timedelta(0)


def test_fixed_clock_rejects_a_naive_start() -> None:
    with pytest.raises(ValueError, match="aware"):
        FixedClock(datetime(2026, 11, 29, 9, 15, 2))


def test_fixed_clock_never_goes_backwards() -> None:
    """Monotonic time cannot decrease; a test that needs 'earlier' should start earlier instead."""
    clock = FixedClock(START)
    with pytest.raises(ValueError, match="backwards"):
        clock.advance(timedelta(seconds=-1))


# --- Port ------------------------------------------------------------------------------------


@pytest.mark.parametrize("make", [SystemClock, lambda: FixedClock(START)])
def test_server_clocks_plug_into_the_core_clock_port(make: Callable[[], Clock]) -> None:
    """Both adapters satisfy ogk_core's Clock port, so core code such as TrustedTime accepts them."""
    clock: Clock = make()
    trusted = TrustedTime(clock)
    assert trusted.now().utcoffset() == timedelta(0)
    assert not trusted.tampered()
