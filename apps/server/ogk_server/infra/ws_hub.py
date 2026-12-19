"""In-RAM hub of the agents' WebSockets: the ``CommandPusher`` adapter (F4.2, F4.6; spec T-044 §3.3).

One ``AgentConnection`` per connected device: a bounded queue and one sender task. ``push`` only puts
the frame in the queue (never awaits the network), so a slow or dead agent cannot hold up the parent's
request or the event loop. A full queue, a send that takes more than ``send_timeout`` seconds or any
send error closes that connection; the command is still ``pending`` and the heartbeat delivers it.

Single process by design (``--workers 1``, 02 §2). A Redis-backed hub would implement the same
``CommandPusher`` Protocol for several workers (05 §3.6); it is not built.

Close codes (spec T-044 D2): ``4000`` superseded by a newer connection of the same device, ``4403``
the device was revoked, ``1008`` the agent sent data (it never does), ``1013`` too slow, ``1001`` the
server is shutting down.

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterable
from typing import Protocol

import structlog
from ogk_core.protocol.messages import SignedEnvelope

log = structlog.get_logger(__name__)

CLOSE_SUPERSEDED = 4000
CLOSE_REVOKED = 4403
CLOSE_POLICY = 1008
CLOSE_TOO_SLOW = 1013
CLOSE_GOING_AWAY = 1001
QUEUE_SIZE = 24  # room for the replay of 20 pending commands on connect plus a few new frames; full = stuck peer
SEND_TIMEOUT_SEC = 5.0


class AgentSocket(Protocol):
    """What the hub needs of a WebSocket (Starlette's ``WebSocket`` fits)."""

    async def send_text(self, data: str) -> None: ...

    async def close(self, code: int = 1000) -> None: ...


class _Close:
    """Queue marker: stop sending and close the socket with ``code``."""

    def __init__(self, code: int) -> None:
        self.code = code


class AgentConnection:
    """The queue and the sender of one connected device. Create it, ``register`` it, run ``run()`` as a task."""

    def __init__(
        self,
        device_id: uuid.UUID,
        children: tuple[uuid.UUID, ...],
        socket: AgentSocket,
        *,
        queue_size: int = QUEUE_SIZE,
        send_timeout: float = SEND_TIMEOUT_SEC,
    ) -> None:
        self.device_id = device_id
        self.children = children
        self._socket = socket
        self._queue: asyncio.Queue[str | _Close] = asyncio.Queue(maxsize=queue_size)
        self._send_timeout = send_timeout
        self.closing = False

    def enqueue(self, frame: str) -> bool:
        """Queue one text frame; False (and the connection is closed) when it is closing or the queue is full."""
        if self.closing:
            return False
        try:
            self._queue.put_nowait(frame)
        except asyncio.QueueFull:
            self.request_close(CLOSE_TOO_SLOW)
            return False
        return True

    def request_close(self, code: int) -> None:
        """Drop what is queued and ask the sender to close the socket; never waits."""
        if self.closing:
            return
        self.closing = True
        while not self._queue.empty():
            self._queue.get_nowait()  # a closing socket delivers nothing more: the heartbeat will
        self._queue.put_nowait(_Close(code))

    async def run(self) -> None:
        """The sender: send queued frames in order until a close is requested or a send fails."""
        code = CLOSE_TOO_SLOW
        try:
            while True:
                item = await self._queue.get()
                if isinstance(item, _Close):
                    code = item.code
                    break
                try:
                    async with asyncio.timeout(self._send_timeout):
                        await self._socket.send_text(item)
                except Exception:  # timeout, peer gone, protocol error: this connection is done
                    break
        finally:
            self.closing = True
            await self._close_socket(code)

    async def _close_socket(self, code: int) -> None:
        try:
            async with asyncio.timeout(self._send_timeout):
                await self._socket.close(code)
        except Exception:  # already closed, or the peer does not answer: nothing more to do
            log.debug("agent_socket_close_failed", code=code)


class InMemoryCommandHub:
    """Maps a device id to its one live connection. Implements ``application.ports.CommandPusher``."""

    def __init__(self) -> None:
        self._by_device: dict[uuid.UUID, AgentConnection] = {}

    def register(self, conn: AgentConnection) -> AgentConnection | None:
        """Make ``conn`` the device's connection; return the older one (the caller closes it with ``4000``)."""
        previous = self._by_device.get(conn.device_id)
        self._by_device[conn.device_id] = conn
        return previous

    def unregister(self, conn: AgentConnection) -> None:
        """Forget ``conn`` unless a newer connection of the device has already replaced it."""
        if self._by_device.get(conn.device_id) is conn:
            del self._by_device[conn.device_id]

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        conn = self._by_device.get(device_id)
        return conn is not None and conn.enqueue(envelope.model_dump_json())

    def close(self, device_id: uuid.UUID, code: int) -> None:
        """Ask the device's connection to close (revoke: ``4403``). Never waits on the peer."""
        conn = self._by_device.get(device_id)
        if conn is not None:
            conn.request_close(code)

    def close_many(self, device_ids: Iterable[uuid.UUID], code: int) -> None:
        for device_id in device_ids:
            self.close(device_id, code)

    def close_all(self, code: int) -> None:
        for conn in list(self._by_device.values()):
            conn.request_close(code)

    def devices_of(self, child_id: uuid.UUID) -> list[uuid.UUID]:
        """The connected devices that serve ``child_id`` (the nudge goes to each of them)."""
        return [d for d, conn in self._by_device.items() if child_id in conn.children and not conn.closing]

    def connected_ids(self) -> list[uuid.UUID]:
        return [d for d, conn in self._by_device.items() if not conn.closing]

    def is_connected(self, device_id: uuid.UUID) -> bool:
        conn = self._by_device.get(device_id)
        return conn is not None and not conn.closing
