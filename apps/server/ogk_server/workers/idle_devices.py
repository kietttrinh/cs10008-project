"""Runs ``ExpireIdleDevices`` once an hour for as long as the server lives (F4.1, spec T-094 D4).

The same loop as ``PolicyRenewalWorker``: a failing round logs one line and the next round tries again;
a full batch runs the next round at once. Only cancellation (server shutdown) ends it.

Owner: SV-Server · Task: T-094, T-124
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import structlog

from ogk_server.application.removals import IDLE_BATCH

log = structlog.get_logger(__name__)

Sleep = Callable[[float], Awaitable[None]]


class IdleDeviceWorker:
    def __init__(self, expire: Callable[[], Awaitable[int]], interval_sec: float, sleep: Sleep = asyncio.sleep) -> None:
        self._expire = expire
        self._interval = interval_sec
        self._sleep = sleep

    async def run(self) -> None:
        """First round at once, then every ``interval_sec``."""
        while True:
            more = False
            try:
                more = await self._expire() >= IDLE_BATCH
            except Exception as exc:  # not CancelledError: that is a BaseException and ends the loop
                log.error("idle_devices_round_failed", error_class=type(exc).__name__)
            if not more:
                await self._sleep(self._interval)
