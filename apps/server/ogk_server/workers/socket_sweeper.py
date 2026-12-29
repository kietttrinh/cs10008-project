"""Closes the WebSockets of devices that are no longer ``active`` (T-044, audit finding).

A revoke committed by this server process closes the socket at once (``SqlUnitOfWork``). Two cases
never reach that hook: the operator CLI (``ogk_admin revoke-device``) is a separate process with no
hub, and a revoke can commit between the handshake check and the registration. Without a close, the
socket would live on (it is authenticated at the handshake only) and keep receiving nudges. So every
``interval_sec`` the connected ids are looked up in the database, bypassing the 30 s cache, and the
revoked ones are closed with ``4403``. One indexed read per connected device per round.

Owner: SV-Server · Task: T-044, T-124
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import structlog

from ogk_server.application.ports import UnitOfWork
from ogk_server.infra.ws_hub import CLOSE_REVOKED, InMemoryCommandHub

log = structlog.get_logger(__name__)

SWEEP_INTERVAL_SEC = 30.0


async def close_revoked(hub: InMemoryCommandHub, uow: UnitOfWork) -> int:
    """Close every connected device that is not ``active`` in the database; return how many."""
    connected = hub.connected_ids()
    if not connected:
        return 0
    closed = 0
    async with uow as reader:
        for device_id in connected:
            if await reader.devices.get_active(device_id) is None:
                hub.close(device_id, CLOSE_REVOKED)
                closed += 1
    return closed


class SocketSweeper:
    def __init__(
        self,
        hub: InMemoryCommandHub,
        new_reader: Callable[[], UnitOfWork],
        interval_sec: float = SWEEP_INTERVAL_SEC,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._hub = hub
        self._new_reader = new_reader
        self._interval = interval_sec
        self._sleep = sleep

    async def run(self) -> None:
        """Forever, until cancelled at shutdown; a failed round logs one line and the next one tries again."""
        while True:
            await self._sleep(self._interval)
            try:
                if closed := await close_revoked(self._hub, self._new_reader()):
                    log.info("revoked_sockets_closed", closed=closed)
            except Exception as exc:  # not CancelledError: that is a BaseException and ends the loop
                log.error("socket_sweep_failed", error_class=type(exc).__name__)
