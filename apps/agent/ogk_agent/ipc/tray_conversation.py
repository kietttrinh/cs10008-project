"""The protocol on one connection: prove who you are, then report.

Order of checks: the OS-reported session of the client process must be the console session;
the first frame must be a `Hello` that names that same session; only then does the tray open
the gate. Afterwards every frame is checked against the whitelist and anything else is
dropped with a code. The content of a bad frame is never logged.

Owner: SV-Client · Task: T-015, T-090
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol import ipc

from ogk_agent.ipc.pipe_server import FrameEnd
from ogk_agent.ipc.tray_link import TrayLink
from ogk_agent.ipc.tray_messages import bus_event, parse_tray
from ogk_agent.ipc.tray_presence import TrayPresence
from ogk_agent.service.event_bus import EventBus

log = structlog.get_logger()

_MAX_DROP_LOGS = 10  # a client that sends rubbish in a loop must not fill the disk


class TrayConversation:
    """Serve one connection from the first byte until it closes.

    Owner: SV-Client · Task: T-015, T-090
    """

    def __init__(
        self,
        bus: EventBus,
        presence: TrayPresence,
        link: TrayLink,
        *,
        hello_timeout_sec: float,
        on_adopted: Callable[[], None],
        answer_today: Callable[[Callable[[ipc.TodayReport], bool]], bool],
        query_min_interval_sec: float,
        clock: Clock,
        attribute: Callable[[object], object | None] | None = None,
    ) -> None:
        self._bus = bus
        self._presence = presence
        self._link = link
        self._hello_timeout = hello_timeout_sec
        self._on_adopted = on_adopted
        self._answer_today = answer_today
        self._query_min_interval = query_min_interval_sec
        self._clock = clock
        self._attribute = attribute  # says which child a report is for; None from it drops it
        self._replied_at: float | None = None
        self._drops = 0

    async def run(self) -> None:
        self._link.start()
        try:
            if await self._greet():
                self._on_adopted()
                await self._listen()
        except Exception:  # an OS error on one connection must not become an unseen task error
            log.warning("pipe_connection_failed")
        finally:
            await self._presence.release(self._link)  # publishes only if this link is the tray
            await self._link.close()

    async def _greet(self) -> bool:
        session_id = self._link.session_id
        if not self._presence.is_console(session_id):
            log.warning("pipe_session_refused")  # before reading: a foreign client gets no time
            return False
        deadline = asyncio.get_running_loop().time() + self._hello_timeout
        try:
            async with asyncio.timeout_at(deadline):
                hello = self._decode(await self._link.read_frame())
            if isinstance(hello, ipc.Hello) and hello.session_id == session_id:
                return await self._presence.adopt(self._link, deadline=deadline)
        except TimeoutError:
            pass
        log.warning("pipe_hello_refused")
        return False

    async def _listen(self) -> None:
        while True:
            try:
                frame = await self._link.read_report()
            except TimeoutError:
                log.warning("pipe_tray_silent")  # NT1 requires reports while the desktop is unlocked.
                return
            if isinstance(frame, FrameEnd):
                self._decode(frame)
                return
            if not self._presence.owns(self._link):  # checked before the message can count
                return
            await self._dispatch(frame)
            await asyncio.sleep(0)  # buffered frames must not starve the other tasks

    async def _dispatch(self, frame: bytes) -> None:
        message = parse_tray(frame)
        if isinstance(message, ipc.QueryView):
            if message.view == "today":
                self._reply_today()
            return
        session_id = self._link.session_id
        event = None if message is None or session_id is None else bus_event(message, session_id)
        if event is not None and self._attribute is not None:
            event = self._attribute(event)
        if event is None:
            self._note_drop()
            return
        await self._bus.publish(event)

    def _reply_today(self) -> None:
        now = self._clock.monotonic()  # the injected clock, so tests move time without touching the event loop
        if self._replied_at is not None and now - self._replied_at < self._query_min_interval:
            return
        # Every attempt counts, even a failed one: a tray that keeps asking must not make the service rebuild
        # (and log) the report each time.
        self._replied_at = now
        # A reply belongs to this connection and must never be sent to a later owner.
        self._answer_today(self._link.offer)

    @staticmethod
    def _decode(frame: bytes | FrameEnd) -> ipc.TrayToService | None:
        if isinstance(frame, FrameEnd):
            if frame is FrameEnd.TOO_LARGE:
                log.warning("pipe_frame_too_large")
            return None
        return parse_tray(frame)

    def _note_drop(self) -> None:
        if self._drops < _MAX_DROP_LOGS:
            self._drops += 1
            log.warning("pipe_message_dropped")
