"""Runs ``ExpireRequests`` every ``OGK_REQUEST_SWEEP_SEC`` seconds (60 by default; NT3, spec T-048 §2.3).

The first round waits one interval: right after a start the agents come back from backoff, and a late
expiry costs nothing because a decision also checks the expiry itself. A full batch runs the next round
at once. The loop never dies of a failure; only cancellation (server shutdown) ends it.

Owner: SV-Server · Task: T-048, T-124
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import structlog

from ogk_server.application.expire_requests import ExpiryReport

log = structlog.get_logger(__name__)

Sleep = Callable[[float], Awaitable[None]]


class RequestExpiryWorker:
    def __init__(
        self, expire: Callable[[], Awaitable[ExpiryReport]], interval_sec: float, sleep: Sleep = asyncio.sleep
    ) -> None:
        self._expire = expire
        self._interval = interval_sec
        self._sleep = sleep

    async def run(self) -> None:
        await self._sleep(self._interval)
        while True:
            more = False
            try:
                more = (await self._expire()).more
            except Exception as exc:  # not CancelledError: that is a BaseException and ends the loop
                log.error("request_expiry_round_failed", error_class=type(exc).__name__)
            if not more:
                await self._sleep(self._interval)
