"""The pipe server port: how the service talks to the tray, without any Windows call.

A frame is a 4-byte big-endian length followed by UTF-8 JSON. A pipe is a byte stream, so
one read may return half a frame or two frames at once: the reader therefore asks for exact
sizes. The real adapter (`platform/windows/pipe.py`) and the fake (`platform/fake/pipe.py`)
share these helpers.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from enum import StrEnum
from typing import Protocol

from ogk_core.protocol import ipc

_HEADER_BYTES = 4


class FrameEnd(StrEnum):
    """Why no further frame can be read from a connection (the values are log codes)."""

    CLOSED = "pipe_closed"
    TOO_LARGE = "pipe_frame_too_large"


class PipeNameTaken(Exception):
    """Another process already owns the pipe name, so nothing may be served (threat S9)."""

    code = "pipe_squatted"


class PipeClosed(Exception):
    """The server was stopped, or the connection can no longer carry data."""


class PipeConnection(Protocol):
    """One client of the pipe."""

    @property
    def session_id(self) -> int | None:
        """Windows session of the client process, as the OS reports it (never as the client claims)."""

    @property
    def peer_pid(self) -> int | None:
        """OS-verified tray process ID, available on the production Windows pipe."""

    @property
    def peer_creation_time(self) -> int | None:
        """Creation time taken from the same process handle as the verified image."""

    async def read_frame(self) -> bytes | FrameEnd:
        """The body of the next frame, or why there will be none."""

    async def send(self, data: bytes) -> None:
        """Write one complete frame. Raise `PipeClosed` when it cannot be delivered."""

    async def close(self) -> None:
        """Drop the client and wake any pending read or send. Idempotent."""


class PipeServer(Protocol):
    """Owns the pipe name and hands out connections."""

    async def start(self) -> None:
        """Claim the name. Raise `PipeNameTaken` if someone else holds it."""

    async def accept(self) -> PipeConnection:
        """Wait for the next client. Raise `PipeClosed` once the server is stopped."""

    async def stop(self) -> None:
        """Release the name and every handle and thread. Idempotent."""


async def read_exactly(read_some: Callable[[int], Awaitable[bytes | None]], size: int) -> bytes | None:
    """Collect exactly `size` bytes, or None if the stream ends first."""
    data = bytearray()
    while len(data) < size:
        piece = await read_some(size - len(data))
        if not piece:
            return None
        data += piece
    return bytes(data)


async def read_frame(read: Callable[[int], Awaitable[bytes | None]]) -> bytes | FrameEnd:
    """Read one frame; the length is checked BEFORE the body is requested.

    That order is what protects memory: a client that announces 4 GB is dropped without the
    service ever allocating or reading it.
    """
    header = await read(_HEADER_BYTES)
    if header is None:
        return FrameEnd.CLOSED
    try:
        length = ipc.read_length(header)
    except ValueError:
        return FrameEnd.TOO_LARGE
    if length == 0:
        return b""
    body = await read(length)
    return FrameEnd.CLOSED if body is None else body
