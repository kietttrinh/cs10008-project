"""Runs ``SweepMailRows`` once an hour for as long as the server lives (spec T-085 §0 D5).

The same loop as ``IdleDeviceWorker``: a failing round logs one line and the next round tries again.
Only cancellation (server shutdown) ends it.

Owner: SV-Server · Task: T-085, T-124
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import structlog

log = structlog.get_logger(__name__)

Sleep = Callable[[float], Awaitable[None]]
SWEEP_INTERVAL_SEC = 3600


class MailRowSweeper:
    def __init__(
        self,
        sweep: Callable[[], Awaitable[int]],
        interval_sec: float = SWEEP_INTERVAL_SEC,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._sweep = sweep
        self._interval = interval_sec
        self._sleep = sleep

    async def run(self) -> None:
        """First round at once, then every ``interval_sec``."""
        while True:
            try:
                await self._sweep()
            except Exception as exc:  # not CancelledError: that is a BaseException and ends the loop
                log.error("mail_rows_round_failed", error_class=type(exc).__name__)
            await self._sleep(self._interval)
