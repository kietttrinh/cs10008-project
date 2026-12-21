"""Which connection is THE tray: the only place that publishes `TrayConnected` and `TrayLost`.

NT1 says nothing may be enforced without a visible tray, so these two events open and close
the enforcement gate. Keeping them in one class makes the rule easy to check: at most one
authenticated connection owns the gate, and only releasing that owner publishes `TrayLost`.
A second or foreign connection that connects and leaves changes nothing.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import structlog
from ogk_core.protocol import ipc

from ogk_agent.ipc.tray_link import TrayLink
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.bus_messages import SessionChanged, TrayConnected, TrayLost
from ogk_agent.service.event_bus import EventBus

log = structlog.get_logger()

HelloAdmission = Callable[[int, int, int], Awaitable[bool]]
HelloCommit = Callable[[int, int, int], bool]


class TrayPresence:
    """Hold the single owning link and announce when it comes and goes.

    Owner: SV-Client · Task: T-015
    """

    def __init__(
        self,
        bus: EventBus,
        sessions: SessionInfo,
        *,
        admit_hello: HelloAdmission | None = None,
        commit_hello: HelloCommit | None = None,
    ) -> None:
        self._bus = bus
        self._sessions = sessions
        self._admit_hello = admit_hello
        self._commit_hello = commit_hello
        self._lock = asyncio.Lock()
        self._owner: TrayLink | None = None
        self._pending: set[TrayLink] = set()
        self._announcement: asyncio.Task[None] | None = None
        self._locked_sessions: set[int] = set()
        self._accepting = False

    def open(self) -> None:
        self._accepting = True

    def is_console(self, session_id: int | None) -> bool:
        """True only for the session at the physical console, asked fresh every time."""
        return session_id is not None and session_id == self._sessions.active_console_session()

    def owner_session(self) -> int | None:
        """The session of the tray that is connected and still at the console, or None."""
        owner = self._owner
        if owner is None or not self.is_console(owner.session_id):
            return None
        return owner.session_id

    def owns(self, link: TrayLink) -> bool:
        """True while `link` is the tray and its session is still at the console."""
        return self._owner is link and self.is_console(link.session_id)

    def send(self, message: ipc.ServiceToTray) -> bool:
        owner = self._owner
        if owner is None or not self.is_console(owner.session_id):
            return False
        return owner.offer(message)

    async def adopt(self, link: TrayLink, *, deadline: float) -> bool:
        """Wait for admission, then claim the link if its session is still eligible."""
        session = link.session_id
        if not self._accepting or session is None or not self.is_console(session):
            return False
        self._pending.add(link)
        try:
            if not await self._admitted(link, session, deadline):
                return False
            async with self._lock:
                if link not in self._pending or not self._accepting or not self.is_console(session):
                    return False
                if self._owner is not None:
                    if self.is_console(self._owner.session_id):
                        log.warning("pipe_second_tray")
                        return False
                    self._drop_owner()
                if not self._commit(link, session):
                    return False
                link.set_session_locked(session in self._locked_sessions)
                self._owner = link
                event = TrayConnected(session, link.peer_pid, link.peer_creation_time)
                announced = self._enqueue(lambda: self._bus.publish(event))
            await asyncio.shield(announced)
            return self.owns(link)
        finally:
            self._pending.discard(link)

    def _commit(self, link: TrayLink, session: int) -> bool:
        if self._commit_hello is None:
            return True
        pid, created = link.peer_pid, link.peer_creation_time
        if pid is None or created is None:
            return False
        return self._commit_hello(session, pid, created)

    async def _admitted(self, link: TrayLink, session: int, deadline: float) -> bool:
        if self._admit_hello is None:
            return True
        pid, created = link.peer_pid, link.peer_creation_time
        if pid is None or created is None:
            return False
        async with asyncio.timeout_at(deadline):
            return await self._admit_hello(session, pid, created)

    async def release(self, link: TrayLink) -> None:
        """Forget `link` if it is the tray; any other link is ignored."""
        await self._release_if(lambda owner: owner is link)

    async def session_changed(self, event: SessionChanged) -> None:
        """Remember locks for future connections and update only the matching owner."""
        kind, session_id = event.kind, event.session_id
        if kind == "lock":
            self._locked_sessions.add(session_id)
        elif kind in ("unlock", "logoff"):
            # A session that leaves the console stays on its lock screen, so `console_disconnect`
            # keeps the lock: the child's tray may reconnect after a fast user switch back.
            self._locked_sessions.discard(session_id)
        if kind in ("logoff", "console_disconnect"):
            self._pending = {link for link in self._pending if link.session_id != session_id}
            await self._release_if(lambda owner: owner.session_id == session_id)
        elif kind in ("lock", "unlock"):
            owner = self._owner
            if owner is not None and owner.session_id == session_id:
                owner.set_session_locked(kind == "lock")

    async def release_stale(self) -> None:
        """Drop a tray whose session is no longer the console, even if no signal arrived."""
        self._pending = {link for link in self._pending if self.is_console(link.session_id)}
        await self._release_if(lambda owner: not self.is_console(owner.session_id))

    async def shutdown(self, flush_sec: float) -> None:
        """Refuse new trays, let queued messages leave, then release the current one."""
        self._accepting = False
        self._pending.clear()
        owner = self._owner
        if owner is not None:
            await owner.flush(flush_sec)
        await self._release_if(lambda _: True)
        if self._announcement is not None:
            await asyncio.shield(self._announcement)

    async def _release_if(self, matches: Callable[[TrayLink], bool]) -> None:
        async with self._lock:
            if self._owner is None or not matches(self._owner):
                return
            announced = self._drop_owner()
        await asyncio.shield(announced)

    def _drop_owner(self) -> asyncio.Task[None]:
        owner, self._owner = self._owner, None
        assert owner is not None
        return self._enqueue(lambda: self._publish_loss_and_close(owner))

    def _enqueue(self, announce: Callable[[], Awaitable[None]]) -> asyncio.Task[None]:
        # A lost tray must be announced after its connection, even if the caller is cancelled.
        previous = self._announcement

        async def publish_in_order() -> None:
            if previous is not None:
                await asyncio.gather(previous, return_exceptions=True)
            await announce()

        task = self._announcement = asyncio.create_task(publish_in_order(), name="ogk-tray-presence")
        return task

    async def _publish_loss_and_close(self, owner: TrayLink) -> None:
        try:
            # Close the enforcement gate as soon as loss is known, before transport cleanup waits.
            await self._bus.publish(TrayLost(owner.session_id if owner.peer_pid is not None else None))
        finally:
            await owner.close()
