"""Runs ``RenewPolicies`` once an hour for as long as the server lives (F4.7).

The loop never dies of a failure: a database that is briefly unavailable logs one line and the next
round tries again. Only cancellation (server shutdown) ends it.

Owner: SV-Server · Task: T-020, T-124
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import structlog

from ogk_server.application.renew_policies import RenewalReport

log = structlog.get_logger(__name__)

Sleep = Callable[[float], Awaitable[None]]


class PolicyRenewalWorker:
    def __init__(
        self, renew: Callable[[], Awaitable[RenewalReport]], interval_sec: float, sleep: Sleep = asyncio.sleep
    ) -> None:
        self._renew = renew
        self._interval = interval_sec
        self._sleep = sleep

    async def run(self) -> None:
        """First round at once (a server that was down for days catches up), then every ``interval_sec``."""
        while True:
            more = False
            try:
                more = (await self._renew()).more
            except Exception as exc:  # not CancelledError: that is a BaseException and ends the loop
                log.error("policy_renewal_round_failed", error_class=type(exc).__name__)
            if not more:  # a full batch means more children are due: go on without waiting
                await self._sleep(self._interval)
