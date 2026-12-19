"""Aggregates ``daily_rollup`` every ``OGK_ROLLUP_SEC`` seconds (5 minutes by default, F3.2).

Window of each round (spec T-041 §3.3): the first round after a start covers 90 days (a server that
was down catches up), every 12th round 7 days (a PC that was offline for up to a week), the others
2 days. The loop never dies of a failure; only cancellation (server shutdown) ends it.

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import structlog

from ogk_server.application.rollup import RollupReport

log = structlog.get_logger(__name__)

Sleep = Callable[[float], Awaitable[None]]

STARTUP_DAYS = 90
WEEK_DAYS = 7
DEFAULT_DAYS = 2
WEEK_EVERY = 12  # rounds: 12 × 5 min = 1 hour


def window_days(round_no: int) -> int:
    """Days the ``round_no``-th round (1, 2, 3, …) recomputes."""
    if round_no == 1:
        return STARTUP_DAYS
    return WEEK_DAYS if round_no % WEEK_EVERY == 0 else DEFAULT_DAYS


class RollupWorker:
    def __init__(
        self, roll_up: Callable[[int], Awaitable[RollupReport]], interval_sec: float, sleep: Sleep = asyncio.sleep
    ) -> None:
        self._roll_up = roll_up
        self._interval = interval_sec
        self._sleep = sleep

    async def run(self) -> None:
        round_no = 0
        while True:
            round_no += 1
            days = window_days(round_no)
            try:
                report = await self._roll_up(days)
                log.info("rollup_round", days=days, children=report.children, failed=report.failed)
            except Exception:  # not CancelledError: that is a BaseException and ends the loop
                log.error("rollup_round_failed", days=days)
            await self._sleep(self._interval)
