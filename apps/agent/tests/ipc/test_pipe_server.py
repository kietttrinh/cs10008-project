"""Frame reader and fake pipe server: the portable half of the named-pipe channel (NT1).

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ogk_agent.ipc.pipe_server import FrameEnd, PipeClosed, PipeNameTaken, read_exactly, read_frame
from ogk_agent.platform.fake.pipe import FakePipeServer
from ogk_core.protocol import ipc


async def _decode(data: bytes, chunk: int = 7) -> list[bytes | FrameEnd]:
    """Read frames from `data` as a pipe would deliver it: in small pieces."""
    position = 0

    async def read_some(size: int) -> bytes:
        nonlocal position
        piece = data[position : position + min(size, chunk)]
        position += len(piece)
        return piece

    results: list[bytes | FrameEnd] = []
    while True:
        result = await read_frame(lambda size: read_exactly(read_some, size))
        results.append(result)
        if isinstance(result, FrameEnd):
            return results


def test_nt1_frames_split_into_chunks_are_reassembled() -> None:
    first = ipc.Hello(session_id=1, tray_version="1")
    second = ipc.InputActivity(idle_sec=3)
    frames = asyncio.run(_decode(ipc.frame(first) + ipc.frame(second), chunk=3))
    assert frames == [ipc.frame(first)[4:], ipc.frame(second)[4:], FrameEnd.CLOSED]


def test_nt1_oversized_length_is_reported_without_reading_the_body() -> None:
    header = (ipc.MAX_FRAME + 1).to_bytes(4, "big")
    assert asyncio.run(_decode(header + b"x" * 10)) == [FrameEnd.TOO_LARGE]


@pytest.mark.parametrize("data", [b"", b"\x00\x00", (5).to_bytes(4, "big") + b"ab"])
def test_nt1_a_cut_off_frame_means_the_connection_closed(data: bytes) -> None:
    assert asyncio.run(_decode(data)) == [FrameEnd.CLOSED]


@given(st.binary(max_size=300))
def test_nt1_frame_reader_never_raises_on_arbitrary_bytes(data: bytes) -> None:
    results = asyncio.run(_decode(data))
    assert isinstance(results[-1], FrameEnd)


async def test_nt1_stopped_server_ends_accept_and_a_taken_name_is_refused() -> None:
    server = FakePipeServer()
    await server.start()
    accepting = asyncio.create_task(server.accept())
    await asyncio.sleep(0)
    await server.stop()
    with pytest.raises(PipeClosed):
        await asyncio.wait_for(accepting, 1)
    with pytest.raises(PipeClosed):
        await server.accept()
    with pytest.raises(PipeNameTaken):
        await FakePipeServer(taken=True).start()


async def test_nt1_closing_a_fake_connection_wakes_a_pending_read_and_send() -> None:
    server = FakePipeServer()
    await server.start()
    client = server.connect(1, capacity=1)
    connection = await server.accept()
    await connection.send(b"first")  # fills the only free slot
    reading = asyncio.create_task(connection.read_frame())
    sending = asyncio.create_task(connection.send(b"second"))
    await asyncio.sleep(0)
    await connection.close()
    assert await asyncio.wait_for(reading, 1) is FrameEnd.CLOSED
    with pytest.raises(PipeClosed):
        await asyncio.wait_for(sending, 1)
    assert client.closed.is_set()
