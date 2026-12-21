"""The real named pipe, on a Windows 10/11 machine (marker `windows`).

No administrator rights are needed: the tests use their own pipe name, and a test access
list because the test account is neither SYSTEM nor necessarily an interactive user.
Run: `uv run pytest apps/agent/tests/platform/test_windows_pipe_real.py -m windows`.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio
import os
import sys
import threading
import time
import uuid
from pathlib import PureWindowsPath

import pytest
from ogk_agent.ipc.pipe_server import FrameEnd, PipeClosed, PipeNameTaken
from ogk_agent.platform.windows.pipe import WindowsPipeServer
from ogk_agent.platform.windows.pipe_api import PIPE_SDDL, Win32PipeApi
from ogk_agent.platform.windows.pipe_client import Win32PipeClient
from ogk_agent.platform.windows.process_image import PROCESS_QUERY_LIMITED_INFORMATION, Win32ProcessImage
from ogk_core.protocol import ipc

pytestmark = [pytest.mark.windows, pytest.mark.skipif(sys.platform != "win32", reason="needs Windows named pipes")]

_TEST_SDDL = "D:(A;;GA;;;WD)"  # everyone: for a throw-away pipe with a random name only
_GUARD_SEC = 10.0


def _name() -> str:
    return rf"\\.\pipe\ogk-test-{uuid.uuid4().hex}"


def _server(name: str, sddl: str = _TEST_SDDL) -> WindowsPipeServer:
    # The process image can differ from sys.executable when a venv uses a launcher executable.
    processes = Win32ProcessImage()
    handle = processes.open_process(os.getpid(), PROCESS_QUERY_LIMITED_INFORMATION)
    try:
        image = PureWindowsPath(processes.image(handle))
    finally:
        processes.close(handle)
    return WindowsPipeServer(Win32PipeApi(name=name, sddl=sddl, image_path=image))


def _receive(client: Win32PipeClient, size: int) -> bytes:
    data = b""
    deadline = time.monotonic() + _GUARD_SEC
    while len(data) < size and time.monotonic() < deadline:
        data += client.receive()
        time.sleep(0.01)
    return data


async def test_nt1_real_pipe_round_trip_reports_the_client_session() -> None:
    from ogk_agent.platform.windows.session import WtsSessionInfo

    name = _name()
    server = _server(name)
    client = Win32PipeClient(name)
    await server.start()
    try:
        accepting = asyncio.create_task(server.accept())
        await asyncio.sleep(0)
        assert await asyncio.to_thread(client.connect)
        connection = await asyncio.wait_for(accepting, _GUARD_SEC)
        assert connection.session_id == WtsSessionInfo().session_of_pid(os.getpid())
        hello = ipc.frame(ipc.InputActivity(idle_sec=1))
        client.send(hello)
        assert await asyncio.wait_for(connection.read_frame(), _GUARD_SEC) == hello[4:]
        reply = ipc.frame(ipc.Warn(minutes_left=5))
        await asyncio.wait_for(connection.send(reply), _GUARD_SEC)
        assert await asyncio.to_thread(_receive, client, len(reply)) == reply
        client.close()
        assert await asyncio.wait_for(connection.read_frame(), _GUARD_SEC) is FrameEnd.CLOSED
        await connection.close()
    finally:
        client.close()
        await asyncio.wait_for(server.stop(), _GUARD_SEC)


async def test_nt1_real_pipe_name_cannot_be_taken_twice_and_is_released_on_stop() -> None:
    name = _name()
    first = _server(name, PIPE_SDDL)  # also proves the production access list parses
    await first.start()
    try:
        with pytest.raises(PipeNameTaken):
            await _server(name).start()
    finally:
        await first.stop()
    again = _server(name)
    await again.start()
    await again.stop()


async def test_nt1_real_pipe_stop_leaves_no_thread_behind() -> None:
    server = _server(_name())
    await server.start()
    accepting = asyncio.create_task(server.accept())
    await asyncio.sleep(0)
    await asyncio.wait_for(server.stop(), _GUARD_SEC)
    with pytest.raises(PipeClosed):
        await asyncio.wait_for(accepting, _GUARD_SEC)
    assert [t.name for t in threading.enumerate() if t.name.startswith("ogk-pipe")] == []


async def test_nt1_real_pipe_close_ends_a_pending_read() -> None:
    name = _name()
    server = _server(name)
    client = Win32PipeClient(name)
    await server.start()
    try:
        accepting = asyncio.create_task(server.accept())
        await asyncio.sleep(0)
        assert await asyncio.to_thread(client.connect)
        connection = await asyncio.wait_for(accepting, _GUARD_SEC)
        reading = asyncio.create_task(connection.read_frame())
        await asyncio.sleep(0)
        await asyncio.wait_for(connection.close(), _GUARD_SEC)
        assert await asyncio.wait_for(reading, _GUARD_SEC) is FrameEnd.CLOSED
    finally:
        client.close()
        await asyncio.wait_for(server.stop(), _GUARD_SEC)
