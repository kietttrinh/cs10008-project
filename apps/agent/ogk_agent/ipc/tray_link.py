"""One tray connection with a bounded send queue, so sending never blocks the service.

Why a queue: the code that wants to tell the tray something runs inside a bus handler. If it
wrote to the pipe directly, a frozen tray would freeze the quota clock and the lock too.
Instead the message is queued and one writer task does the slow part. A tray that cannot
keep up is disconnected; the NT1 gate then closes and it may reconnect.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio
import contextlib

import structlog
from ogk_core.protocol import ipc

from ogk_agent.ipc.pipe_server import FrameEnd, PipeConnection

log = structlog.get_logger()


class TrayLink:
    """Owns one `PipeConnection` and the task that writes to it.

    Owner: SV-Client · Task: T-015
    """

    def __init__(
        self, connection: PipeConnection, *, queue_size: int, send_timeout_sec: float, silent_timeout_sec: float
    ) -> None:
        self._connection = connection
        self._send_timeout = send_timeout_sec
        self._silent_timeout = silent_timeout_sec
        # The silence clock is off only while the session is locked. A new link counts as unlocked,
        # so a caller that forgets to set the lock state still gets a deadline (fail closed, NT1).
        self._locked = False
        self._silent_since = 0.0  # reset when a read starts and when the session unlocks
        self._reading: asyncio.Timeout | None = None
        self._queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=queue_size)
        self._writer: asyncio.Task[None] | None = None
        self._dropping: asyncio.Task[None] | None = None  # kept so the task is not garbage-collected
        self._closed = False

    @property
    def session_id(self) -> int | None:
        return self._connection.session_id

    @property
    def peer_pid(self) -> int | None:
        return self._connection.peer_pid

    @property
    def peer_creation_time(self) -> int | None:
        return self._connection.peer_creation_time

    def start(self) -> None:
        if self._writer is None and not self._closed:
            self._writer = asyncio.create_task(self._write(), name="ogk-tray-writer")

    async def read_frame(self) -> bytes | FrameEnd:
        return await self._connection.read_frame()

    def set_session_locked(self, locked: bool) -> None:
        """Pause the silence timer on lock and give the tray a full interval on unlock."""
        if locked == self._locked:
            return
        self._locked = locked
        if not locked:
            self._silent_since = asyncio.get_running_loop().time()
        # Change the deadline in place so a pending read can still detect a closed pipe.
        if self._reading is not None and not self._reading.expired():
            self._reading.reschedule(self._silence_deadline())

    async def read_report(self) -> bytes | FrameEnd:
        """Read after Hello, with a silence deadline only while the session is unlocked."""
        # Each read gets a fresh interval, so slow handling of the previous frame never counts as silence.
        self._silent_since = asyncio.get_running_loop().time()
        try:
            async with asyncio.timeout_at(self._silence_deadline()) as timeout:
                self._reading = timeout
                return await self.read_frame()
        finally:
            self._reading = None

    def _silence_deadline(self) -> float | None:
        return None if self._locked else self._silent_since + self._silent_timeout

    def offer(self, message: ipc.ServiceToTray) -> bool:
        """Queue a message without waiting. False means it will never be sent."""
        if self._closed:
            return False
        try:
            self._queue.put_nowait(ipc.frame(message))
        except asyncio.QueueFull:
            log.warning("pipe_tray_slow")
            self._closed = True
            self._dropping = asyncio.create_task(self.close(), name="ogk-tray-drop")
            return False
        except ValueError:  # larger than one frame may be
            log.warning("pipe_message_too_large")
            return False
        return True

    async def flush(self, timeout_sec: float) -> None:
        """Give queued messages (for example a last "clear") a short chance to leave."""
        if self._closed:
            return
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(timeout_sec):
                await self._queue.join()

    async def close(self) -> None:
        """Stop the writer and drop the client. Safe to call more than once."""
        self._closed = True
        writer = self._writer
        if writer is not None and writer is not asyncio.current_task():
            writer.cancel()
            await asyncio.gather(writer, return_exceptions=True)
        await self._connection.close()

    async def _write(self) -> None:
        while True:
            data = await self._queue.get()
            try:
                async with asyncio.timeout(self._send_timeout):
                    await self._connection.send(data)
            except TimeoutError:
                log.warning("pipe_tray_slow")
                break
            except Exception:  # the client went away, or the OS call failed
                log.warning("pipe_send_failed")
                break
            self._queue.task_done()
        self._closed = True
        await self._connection.close()  # wakes the reader, which then releases the tray
