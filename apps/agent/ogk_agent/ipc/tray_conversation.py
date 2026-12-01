"""The protocol on one connection: prove who you are, then report.

Order of checks: the OS-reported session of the client process must be the console session;
the first frame must be a `Hello` that names that same session; only then does the tray open
the gate. Afterwards every frame is checked against the whitelist and anything else is
dropped with a code. The content of a bad frame is never logged.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import structlog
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

    Owner: SV-Client · Task: T-015
    """

    def __init__(
        self,
        bus: EventBus,
        presence: TrayPresence,
        link: TrayLink,
        *,
        hello_timeout_sec: float,
        silent_timeout_sec: float = 15.0,
        on_adopted: Callable[[], None],
    ) -> None:
        self._bus = bus
        self._presence = presence
        self._link = link
        self._hello_timeout = hello_timeout_sec
        self._silent_timeout = silent_timeout_sec
        self._on_adopted = on_adopted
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
        hello = await self._first_message()
        if not isinstance(hello, ipc.Hello) or hello.session_id != session_id:
            log.warning("pipe_hello_refused")
            return False
        return await self._presence.adopt(self._link)

    async def _first_message(self) -> ipc.TrayToService | None:
        try:
            async with asyncio.timeout(self._hello_timeout):
                frame = await self._link.read_frame()
        except TimeoutError:
            return None
        return self._decode(frame)

    async def _listen(self) -> None:
        while True:
            try:
                async with asyncio.timeout(self._silent_timeout):
                    frame = await self._link.read_frame()
            except TimeoutError:
                log.warning("pipe_tray_silent")  # NT1: a silent tray must not keep the gate open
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
        session_id = self._link.session_id
        event = None if message is None or session_id is None else bus_event(message, session_id)
        if event is None:
            self._note_drop()
            return
        await self._bus.publish(event)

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
