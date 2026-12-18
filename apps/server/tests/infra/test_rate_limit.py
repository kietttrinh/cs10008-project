"""Token bucket per key on the monotonic clock (04 §5.2: /enroll 5 per minute per IP).

Owner: SV-Server · Task: T-011, T-050
"""

from __future__ import annotations

from datetime import timedelta

from ogk_server.infra.clock import FixedClock
from ogk_server.infra.rate_limit import TokenBucketLimiter


def _limiter(clock: FixedClock, max_keys: int = 10_000) -> TokenBucketLimiter:
    return TokenBucketLimiter(capacity=5, period_sec=60, clock=clock, max_keys=max_keys)


def test_f4_5_five_per_minute_then_wait(clock: FixedClock) -> None:
    limiter = _limiter(clock)
    assert [limiter.acquire("203.0.113.7") for _ in range(5)] == [0] * 5
    assert limiter.acquire("203.0.113.7") == 12  # one token comes back every 60/5 = 12 s


def test_f4_5_each_client_has_its_own_bucket(clock: FixedClock) -> None:
    limiter = _limiter(clock)
    for _ in range(5):
        limiter.acquire("203.0.113.7")
    assert limiter.acquire("198.51.100.9") == 0


def test_f4_5_tokens_come_back_over_time(clock: FixedClock) -> None:
    limiter = _limiter(clock)
    for _ in range(5):
        limiter.acquire("a")
    clock.advance(timedelta(seconds=11))
    assert limiter.acquire("a") == 1  # almost there
    clock.advance(timedelta(seconds=1))
    assert limiter.acquire("a") == 0


def test_f4_5_an_idle_client_gets_only_a_burst_of_five(clock: FixedClock) -> None:
    limiter = _limiter(clock)
    limiter.acquire("a")
    clock.advance(timedelta(hours=1))
    assert [limiter.acquire("a") for _ in range(6)] == [0, 0, 0, 0, 0, 12]


def test_f4_5_refused_requests_do_not_dig_a_deeper_hole(clock: FixedClock) -> None:
    """Hammering while limited must not push the next allowed request further away."""
    limiter = _limiter(clock)
    for _ in range(5):
        limiter.acquire("a")
    for _ in range(50):
        assert limiter.acquire("a") == 12
    clock.advance(timedelta(seconds=12))
    assert limiter.acquire("a") == 0


def test_f4_5_memory_stays_bounded(clock: FixedClock) -> None:
    """A flood of distinct addresses cannot grow the table without limit."""
    limiter = _limiter(clock, max_keys=100)
    for i in range(1000):
        limiter.acquire(f"10.0.{i // 256}.{i % 256}")
    assert len(limiter) <= 100


def test_f5_a_refilled_bucket_is_forgotten(clock: FixedClock) -> None:
    """PRIVACY §2: an IP (or session hash) stays in RAM only while its bucket is not full again,
    at most ``period_sec`` after its last request. A full bucket and no bucket behave the same."""
    limiter = _limiter(clock)
    for key in ("192.0.2.1", "192.0.2.2"):
        for _ in range(5):
            limiter.acquire(key)
    clock.advance(timedelta(seconds=30))
    for _ in range(5):
        limiter.acquire("192.0.2.3")
    assert len(limiter) == 3  # half refilled: still remembered
    clock.advance(timedelta(seconds=31))
    limiter.acquire("192.0.2.4")
    assert len(limiter) == 2  # .1 and .2 are full again and gone; .3 is not full yet


def test_f5_an_emptied_bucket_is_kept_until_it_refills(clock: FixedClock) -> None:
    limiter = _limiter(clock)
    for _ in range(5):
        limiter.acquire("a")
    clock.advance(timedelta(seconds=59))
    limiter.acquire("b")
    assert limiter.acquire("a") == 0 and len(limiter) == 2
