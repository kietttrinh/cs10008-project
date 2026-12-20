"""Fake pipe server built on asyncio queues, with a scripted client side for tests.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio

from ogk_core.protocol import ipc

from ogk_agent.ipc.pipe_server import (
    FrameEnd,
    PipeClosed,
    PipeConnection,
    PipeNameTaken,
    read_exactly,
    read_frame,
)

_GUARD_SEC = 1.0  # only stops a broken test from hanging; it never orders events


class FakePipeConnection:
    """Both ends of one connection; `client_*` and `next_message` play the tray.

    `capacity` is how many unread frames fit before `send` blocks (0 means no limit), which
    is how a test imitates a tray that stopped reading.

    Owner: SV-Client · Task: T-015
    """

    def __init__(
        self,
        session_id: int | None,
        *,
        capacity: int = 0,
        peer_pid: int | None = None,
        peer_creation_time: int | None = None,
    ) -> None:
        self._session_id = session_id
        self._peer_pid = peer_pid
        self._peer_creation_time = peer_creation_time
        self._inbound: asyncio.Queue[bytes] = asyncio.Queue()
        self._buffer = bytearray()
        self.delivered: asyncio.Queue[bytes] = asyncio.Queue(maxsize=capacity)
        self.closed = asyncio.Event()  # set when the SERVICE closes the connection

    @property
    def session_id(self) -> int | None:
        return self._session_id

    @property
    def peer_pid(self) -> int | None:
        return self._peer_pid

    @property
    def peer_creation_time(self) -> int | None:
        return self._peer_creation_time

    def client_send(self, data: bytes) -> None:
        self._inbound.put_nowait(data)

    def client_send_message(self, message: ipc.TrayToService) -> None:
        self.client_send(ipc.frame(message))

    def client_close(self) -> None:
        self._inbound.put_nowait(b"")  # an empty read means end of stream

    async def next_message(self) -> ipc.ServiceToTray:
        """The next message the service sent to this tray."""
        data = await asyncio.wait_for(self.delivered.get(), _GUARD_SEC)
        return ipc.parse_from_service(data[4:])

    async def read_frame(self) -> bytes | FrameEnd:
        return await read_frame(lambda size: read_exactly(self._read_some, size))

    async def _read_some(self, size: int) -> bytes | None:
        if not self._buffer:
            if self.closed.is_set():
                return None
            self._buffer += await self._inbound.get()
            if self.closed.is_set() or not self._buffer:
                return None
        piece = bytes(self._buffer[:size])
        del self._buffer[:size]
        return piece

    async def send(self, data: bytes) -> None:
        if self.closed.is_set():
            raise PipeClosed
        putting = asyncio.ensure_future(self.delivered.put(data))
        closing = asyncio.ensure_future(self.closed.wait())
        try:
            await asyncio.wait((putting, closing), return_when=asyncio.FIRST_COMPLETED)
        finally:
            putting.cancel()
            closing.cancel()
            await asyncio.gather(putting, closing, return_exceptions=True)
        if self.closed.is_set():
            raise PipeClosed

    async def close(self) -> None:
        if not self.closed.is_set():
            self.closed.set()
            self._buffer.clear()
            self._inbound.put_nowait(b"")  # wake a pending read


class FakePipeServer:
    """A `PipeServer` whose clients are created by the test with `connect`.

    Owner: SV-Client · Task: T-015
    """

    def __init__(self, *, taken: bool = False) -> None:
        self.taken = taken
        self.running = False
        self.starts = 0
        self.accepts = 0
        self._waiting: asyncio.Queue[FakePipeConnection | Exception] = asyncio.Queue()
        self._connections: list[FakePipeConnection] = []

    async def start(self) -> None:
        self.starts += 1
        if self.taken:
            raise PipeNameTaken
        if not self.running:
            self._waiting = asyncio.Queue()
            self.running = True

    def connect(
        self,
        session_id: int | None,
        *,
        capacity: int = 0,
        peer_pid: int | None = None,
        peer_creation_time: int | None = None,
    ) -> FakePipeConnection:
        connection = FakePipeConnection(
            session_id, capacity=capacity, peer_pid=peer_pid, peer_creation_time=peer_creation_time
        )
        self._connections.append(connection)
        self._waiting.put_nowait(connection)
        return connection

    def fail(self) -> None:
        """Make the waiting `accept` fail the way a broken OS call would."""
        self._waiting.put_nowait(OSError("pipe_accept_failed"))

    async def accept(self) -> PipeConnection:
        self.accepts += 1
        if not self.running and self._waiting.empty():
            raise PipeClosed
        item = await self._waiting.get()
        if isinstance(item, Exception):
            raise item
        return item

    async def stop(self) -> None:
        if not self.running:
            return
        self.running = False
        self._waiting.put_nowait(PipeClosed())
        for connection in self._connections:
            await connection.close()
        self._connections.clear()
