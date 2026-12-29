"""Runs ``ApplyRetention`` once an hour for as long as the server lives (F3.4, spec T-046 §3.5).

The same loop as ``IdleDeviceWorker``: a failing round logs one line and the next round tries again; a
round that stopped on a full batch in any step runs the next one at once. Only cancellation (server
shutdown) ends it.

Owner: SV-Server · Task: T-046, T-124
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import structlog

from ogk_server.application.retention import RetentionReport

log = structlog.get_logger(__name__)

Sleep = Callable[[float], Awaitable[None]]


class RetentionWorker:
    def __init__(
        self, apply: Callable[[], Awaitable[RetentionReport]], interval_sec: float, sleep: Sleep = asyncio.sleep
    ) -> None:
        self._apply = apply
        self._interval = interval_sec
        self._sleep = sleep

    async def run(self) -> None:
        """First round at once, then every ``interval_sec``."""
        while True:
            more = False
            try:
                more = (await self._apply()).more
            except Exception as exc:  # not CancelledError: that is a BaseException and ends the loop
                log.error("retention_round_failed", error_class=type(exc).__name__)
            if not more:
                await self._sleep(self._interval)
