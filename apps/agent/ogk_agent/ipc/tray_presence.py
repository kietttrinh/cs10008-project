"""Which connection is THE tray: the only place that publishes `TrayConnected` and `TrayLost`.

NT1 says nothing may be enforced without a visible tray, so these two events open and close
the enforcement gate. Keeping them in one class makes the rule easy to check: at most one
authenticated connection owns the gate, and only releasing that owner publishes `TrayLost`.
A second or foreign connection that connects and leaves changes nothing.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio

import structlog
from ogk_core.protocol import ipc

from ogk_agent.ipc.tray_link import TrayLink
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import TrayConnected, TrayLost
from ogk_agent.service.event_bus import EventBus

log = structlog.get_logger()


class TrayPresence:
    """Hold the single owning link and announce when it comes and goes.

    Owner: SV-Client · Task: T-015
    """

    def __init__(self, bus: EventBus, sessions: SessionInfo) -> None:
        self._bus = bus
        self._sessions = sessions
        # One change at a time, so `TrayLost` can never overtake the `TrayConnected` before it.
        self._lock = asyncio.Lock()
        self._owner: TrayLink | None = None
        self._accepting = False

    def open(self) -> None:
        self._accepting = True

    def is_console(self, session_id: int | None) -> bool:
        """True only for the session at the physical console, asked fresh every time."""
        return session_id is not None and session_id == self._sessions.active_console_session()

    def owns(self, link: TrayLink) -> bool:
        """True while `link` is the tray and its session is still at the console."""
        return self._owner is link and self.is_console(link.session_id)

    def send(self, message: ipc.ServiceToTray) -> bool:
        owner = self._owner
        if owner is None or not self.is_console(owner.session_id):
            return False
        return owner.offer(message)

    async def adopt(self, link: TrayLink) -> bool:
        """Make `link` the tray and publish `TrayConnected`, unless a live tray already exists."""
        async with self._lock:
            if self._owner is not None:
                if self.is_console(self._owner.session_id):
                    log.warning("pipe_second_tray")
                    return False
                await self._drop_owner()  # it belongs to a session that left the console
            session_id = link.session_id
            if not self._accepting or session_id is None or not self.is_console(session_id):
                return False
            self._owner = link
            await self._bus.publish(TrayConnected(session_id))
            return True

    async def release(self, link: TrayLink) -> None:
        """Forget `link` if it is the tray; any other link is ignored."""
        async with self._lock:
            if self._owner is link:
                await self._drop_owner()

    async def release_session(self, session_id: int) -> None:
        """The session ended or left the console: its tray no longer counts."""
        async with self._lock:
            if self._owner is not None and self._owner.session_id == session_id:
                await self._drop_owner()

    async def release_stale(self) -> None:
        """Drop a tray whose session is no longer the console, even if no signal arrived."""
        async with self._lock:
            if self._owner is not None and not self.is_console(self._owner.session_id):
                await self._drop_owner()

    async def shutdown(self, flush_sec: float) -> None:
        """Refuse new trays, let queued messages leave, then release the current one."""
        self._accepting = False
        owner = self._owner
        if owner is not None:
            await owner.flush(flush_sec)
        async with self._lock:
            if self._owner is not None:
                await self._drop_owner()

    async def _drop_owner(self) -> None:
        owner, self._owner = self._owner, None
        if owner is None:
            return
        try:
            await owner.close()
        finally:
            await self._bus.publish(TrayLost())  # the gate must close even if closing failed
