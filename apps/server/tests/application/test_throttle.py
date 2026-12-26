"""UnknownAccountThrottle: emails without a usable account lock like real ones (spec T-050 §2).

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from ogk_server.application.throttle import UnknownAccountThrottle
from ogk_server.infra.clock import FixedClock


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(datetime(2026, 12, 17, 9, 0, tzinfo=UTC))


@pytest.fixture
def throttle(clock: FixedClock) -> UnknownAccountThrottle:
    return UnknownAccountThrottle(clock, max_failures=5, lock_sec=900)


def test_four_failures_do_not_lock(throttle: UnknownAccountThrottle) -> None:
    for _ in range(4):
        throttle.record_failure("h")
    assert throttle.locked_for("h") == 0


def test_fifth_failure_locks_for_15_minutes(throttle: UnknownAccountThrottle, clock: FixedClock) -> None:
    for _ in range(5):
        throttle.record_failure("h")
    assert throttle.locked_for("h") == 900
    clock.advance(timedelta(seconds=899, milliseconds=500))
    assert throttle.locked_for("h") == 1  # rounded up: never "0 seconds left" while locked
    clock.advance(timedelta(milliseconds=500))
    assert throttle.locked_for("h") == 0


def test_after_the_lock_a_new_count_starts(throttle: UnknownAccountThrottle, clock: FixedClock) -> None:
    for _ in range(5):
        throttle.record_failure("h")
    clock.advance(timedelta(minutes=15))
    for _ in range(4):
        throttle.record_failure("h")
    assert throttle.locked_for("h") == 0
    throttle.record_failure("h")
    assert throttle.locked_for("h") == 900


def test_keys_are_independent(throttle: UnknownAccountThrottle) -> None:
    for _ in range(5):
        throttle.record_failure("a")
    assert (throttle.locked_for("a") > 0, throttle.locked_for("b")) == (True, 0)


def test_memory_is_bounded(clock: FixedClock) -> None:
    throttle = UnknownAccountThrottle(clock, max_failures=5, lock_sec=900, max_keys=3)
    for key in "abcde":
        throttle.record_failure(key)
    assert len(throttle) == 3


def test_record_failure_returns_the_wait_once_locked(throttle: UnknownAccountThrottle) -> None:
    """Like ``ParentRepo.record_failure``: the failure that sets the lock already reports it (login → 423)."""
    assert [throttle.record_failure("h") for _ in range(5)] == [0, 0, 0, 0, 900]


def test_failures_during_the_lock_neither_count_nor_extend_it(
    throttle: UnknownAccountThrottle, clock: FixedClock
) -> None:
    for _ in range(5):
        throttle.record_failure("h")
    clock.advance(timedelta(minutes=1))
    assert [throttle.record_failure("h") for _ in range(6)] == [840] * 6
    clock.advance(timedelta(minutes=14))
    assert throttle.locked_for("h") == 0


def test_f5_a_key_flood_cannot_evict_a_locked_email(clock: FixedClock) -> None:
    """Security review L2: a real account's lock is in the DB, so an unknown email's lock must not be
    flushed out by one-shot failures for random emails (else 401 vs 423 would tell them apart)."""
    throttle = UnknownAccountThrottle(clock, max_failures=5, lock_sec=900, max_keys=3)
    for _ in range(5):
        throttle.record_failure("target")
    for i in range(50):
        throttle.record_failure(f"random-{i}")
    assert throttle.locked_for("target") == 900
    assert len(throttle) == 3


def test_forget_drops_the_count_and_the_lock(throttle: UnknownAccountThrottle) -> None:
    """T-085 review #145: once the email has an account, the account's own counter takes over."""
    for _ in range(5):
        throttle.record_failure("a")
    throttle.record_failure("b")
    throttle.forget("a")
    throttle.forget("missing")
    assert throttle.locked_for("a") == 0 and len(throttle) == 1
    assert throttle.record_failure("a") == 0  # a new count starts
