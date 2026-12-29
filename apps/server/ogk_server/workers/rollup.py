"""Aggregates ``daily_rollup`` every ``OGK_ROLLUP_SEC`` seconds (5 minutes by default, F3.2).

Window of each round (spec T-041 §3.3): after a start the rounds cover 90 days (a server that was
down catches up) until one ends with no failure, then 8 dates about once an hour (every 12th round at
300 s; a PC that was offline for up to a week), and 2 days in the other rounds. The first round waits
``STARTUP_DELAY_SEC`` so it does not meet the agents that come back from backoff after a restart. The
loop never dies of a failure; only cancellation (server shutdown) ends it.

Owner: SV-Server · Task: T-041, T-112, T-124
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import structlog

from ogk_server.application.rollup import RollupReport

log = structlog.get_logger(__name__)

Sleep = Callable[[float], Awaitable[None]]

STARTUP_DAYS = 90
HOURLY_DAYS = 8  # an event 7 days old touches 8 local dates; a midnight before the round is not covered (T-112)
DEFAULT_DAYS = 2
WEEK_EVERY = 12  # rounds at the default 300 s = 1 hour; the worker derives it from its interval
STARTUP_DELAY_SEC = 45.0  # agents retry within about 30-60 s of a server restart (backoff)


def window_days(round_no: int, week_every: int = WEEK_EVERY, caught_up: bool = True) -> int:
    """Days the ``round_no``-th round (1, 2, 3, …) recomputes; the 8-date round comes every ``week_every`` rounds.

    Until a round has caught up (``caught_up`` False, always so for round 1) every round covers 90 days.
    """
    if round_no == 1 or not caught_up:
        return STARTUP_DAYS
    return HOURLY_DAYS if round_no % week_every == 0 else DEFAULT_DAYS


class RollupWorker:
    def __init__(
        self,
        roll_up: Callable[[int], Awaitable[RollupReport]],
        interval_sec: float,
        sleep: Sleep = asyncio.sleep,
        startup_delay_sec: float | None = None,
    ) -> None:
        self._roll_up = roll_up
        self._interval = interval_sec
        self._week_every = max(1, round(3600 / interval_sec)) if interval_sec > 0 else WEEK_EVERY  # about 1 hour
        self._sleep = sleep
        self._startup_delay = STARTUP_DELAY_SEC if startup_delay_sec is None else startup_delay_sec

    async def run(self) -> None:
        await self._sleep(self._startup_delay)
        round_no, caught_up = 0, False
        while True:
            round_no += 1
            done = await self._round(window_days(round_no, self._week_every, caught_up))
            caught_up = caught_up or done
            await self._sleep(self._interval)

    async def _round(self, days: int) -> bool:
        """One round; True when every child was rolled up (children that failed were logged by id)."""
        try:
            report = await self._roll_up(days)
        except Exception as exc:  # not CancelledError: that is a BaseException and ends the loop
            log.error("rollup_round_failed", error_class=type(exc).__name__)
            return False
        return report.failed == 0
