"""Threads, handles and shutdown of the Windows pipe server, over a threaded fake Win32 API.

These run on every OS. The real calls are checked on Windows by
`test_windows_pipe_real.py`.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator, Callable
from pathlib import Path

import pytest
from ogk_agent.ipc.pipe_server import FrameEnd, PipeClosed, PipeNameTaken
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.tray_bridge import BridgeTimings, TrayBridge
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.pipe_api import FakeNamedPipeApi
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.windows.pipe import WindowsPipeServer
from ogk_agent.service.bus_messages import TrayConnected, TrayLost
from ogk_agent.service.event_bus import EventBus
from ogk_core.domain.clock import TrustedTime
from ogk_core.protocol import ipc

_GUARD_SEC = 5.0
HELLO = ipc.frame(ipc.Hello(session_id=1, tray_version="1"))


def pipe_threads() -> list[str]:
    return [thread.name for thread in threading.enumerate() if thread.name.startswith("ogk-pipe")]


async def seen(api: FakeNamedPipeApi, condition: Callable[[], bool]) -> None:
    """Wait until the worker threads have made `condition` true."""
    await asyncio.to_thread(api.wait_until, condition)


@pytest.fixture
def api() -> FakeNamedPipeApi:
    return FakeNamedPipeApi()


@pytest.fixture
async def server(api: FakeNamedPipeApi) -> AsyncIterator[WindowsPipeServer]:
    running = WindowsPipeServer(api)
    await running.start()
    yield running
    await asyncio.wait_for(running.stop(), _GUARD_SEC)
    assert api.open_handles == set()
    assert pipe_threads() == []


async def test_nt1_pipe_frames_travel_both_ways(server: WindowsPipeServer, api: FakeNamedPipeApi) -> None:
    api.client_connect(session_id=3)
    connection = await asyncio.wait_for(server.accept(), _GUARD_SEC)
    assert connection.session_id == 3
    api.client_send(HELLO[:3])
    reading = asyncio.create_task(connection.read_frame())
    api.client_send(HELLO[3:])
    assert await asyncio.wait_for(reading, _GUARD_SEC) == HELLO[4:]
    await connection.send(b"reply")
    assert api.written == [b"reply"]
    api.client_close()
    assert await asyncio.wait_for(connection.read_frame(), _GUARD_SEC) is FrameEnd.CLOSED
    with pytest.raises(PipeClosed):
        await connection.send(b"late")
    await connection.close()


async def test_nt1_a_taken_name_starts_no_thread_and_keeps_no_handle() -> None:
    api = FakeNamedPipeApi(taken=True)
    server = WindowsPipeServer(api)
    with pytest.raises(PipeNameTaken):
        await server.start()
    await server.stop()
    assert api.open_handles == set()
    assert pipe_threads() == []
    with pytest.raises(PipeClosed):
        await server.accept()


async def test_nt1_stop_wakes_a_pending_accept(server: WindowsPipeServer, api: FakeNamedPipeApi) -> None:
    accepting = asyncio.create_task(server.accept())
    await seen(api, lambda: api.connect_calls == 1)
    await asyncio.wait_for(server.stop(), _GUARD_SEC)
    with pytest.raises(PipeClosed):
        await asyncio.wait_for(accepting, _GUARD_SEC)
    await server.stop()


async def test_nt1_the_single_instance_is_reused_only_after_close(
    server: WindowsPipeServer, api: FakeNamedPipeApi
) -> None:
    api.client_connect()
    first = await asyncio.wait_for(server.accept(), _GUARD_SEC)
    accepting = asyncio.create_task(server.accept())
    await asyncio.sleep(0)
    assert api.connect_calls == 1  # no second connect while a client holds the instance
    await first.close()
    await first.close()
    api.client_connect(session_id=2)
    second = await asyncio.wait_for(accepting, _GUARD_SEC)
    assert second.session_id == 2
    assert (api.creates, api.disconnects) == (1, 1)


async def test_nt1_stop_wakes_a_reader_and_an_accept_that_waits_for_the_instance(
    server: WindowsPipeServer, api: FakeNamedPipeApi
) -> None:
    api.client_connect()
    connection = await asyncio.wait_for(server.accept(), _GUARD_SEC)
    reading = asyncio.create_task(connection.read_frame())
    accepting = asyncio.create_task(server.accept())
    await seen(api, lambda: api.read_calls == 1)
    await asyncio.wait_for(server.stop(), _GUARD_SEC)
    assert await asyncio.wait_for(reading, _GUARD_SEC) is FrameEnd.CLOSED
    with pytest.raises(PipeClosed):
        await asyncio.wait_for(accepting, _GUARD_SEC)


async def test_nt1_close_aborts_a_write_that_the_client_never_reads(
    server: WindowsPipeServer, api: FakeNamedPipeApi
) -> None:
    api.stall_writes = True
    api.client_connect()
    connection = await asyncio.wait_for(server.accept(), _GUARD_SEC)
    sending = asyncio.create_task(connection.send(b"stuck"))
    await seen(api, lambda: api.write_calls == 1)
    sending.cancel()  # what the send timeout does
    await asyncio.gather(sending, return_exceptions=True)
    await asyncio.wait_for(connection.close(), _GUARD_SEC)
    assert api.pending_calls == 0  # the worker thread left the call before the disconnect


async def test_nt1_a_cancelled_accept_does_not_connect_twice(server: WindowsPipeServer, api: FakeNamedPipeApi) -> None:
    accepting = asyncio.create_task(server.accept())
    await seen(api, lambda: api.connect_calls == 1)
    accepting.cancel()
    await asyncio.gather(accepting, return_exceptions=True)
    api.client_connect()
    await asyncio.wait_for(server.accept(), _GUARD_SEC)
    assert api.connect_calls == 1


async def test_nt1_an_os_error_on_connect_reaches_the_caller(server: WindowsPipeServer, api: FakeNamedPipeApi) -> None:
    api.fail_connect = True
    with pytest.raises(OSError, match="pipe_connect_failed"):
        await asyncio.wait_for(server.accept(), _GUARD_SEC)


async def test_nt1_a_second_start_is_harmless_and_a_restart_creates_a_new_instance(
    server: WindowsPipeServer, api: FakeNamedPipeApi
) -> None:
    await server.start()
    assert api.creates == 1
    await server.stop()
    await server.start()
    assert api.creates == 2
    api.client_connect()
    await asyncio.wait_for(server.accept(), _GUARD_SEC)


async def test_nt1_bridge_over_the_windows_server_opens_and_closes_the_gate(
    tmp_path: Path, api: FakeNamedPipeApi
) -> None:
    bus = EventBus()
    events: asyncio.Queue[object] = asyncio.Queue()
    bus.subscribe(TrayConnected, events.put)
    bus.subscribe(TrayLost, events.put)
    clock = FakeClock()
    bridge = TrayBridge(
        bus,
        AgentContext(clock, TrustedTime(clock), tmp_path),
        server=WindowsPipeServer(api),
        sessions=FakeSessionInfo(active=1),
        status=lambda: {},
        today=lambda: [],
        send_lock_now=True,
        timings=BridgeTimings(hello_sec=60.0, tick_sec=3600.0),
    )
    await bridge.start()
    api.client_connect()
    api.client_send(HELLO)
    assert await asyncio.wait_for(events.get(), _GUARD_SEC) == TrayConnected(1)
    await asyncio.wait_for(bridge.stop(), _GUARD_SEC)
    assert await asyncio.wait_for(events.get(), _GUARD_SEC) == TrayLost()
    assert api.open_handles == set()
    assert pipe_threads() == []


async def test_t101_lookalike_peer_is_dropped_without_a_read_and_keeps_gate_closed(
    tmp_path: Path, api: FakeNamedPipeApi
) -> None:
    from ogk_agent.service.gate import EnforcementGate

    bus = EventBus()
    changes: asyncio.Queue[TrayConnected] = asyncio.Queue()
    sessions = FakeSessionInfo(active=1)
    gate = EnforcementGate(sessions)
    gate.attach(bus)
    bus.subscribe(TrayConnected, changes.put)
    clock = FakeClock()
    bridge = TrayBridge(
        bus,
        AgentContext(clock, TrustedTime(clock), tmp_path),
        server=WindowsPipeServer(api),
        sessions=sessions,
        status=lambda: {},
        today=lambda: [],
        send_lock_now=True,
    )
    await bridge.start()
    try:
        api.client_connect(session_id=1, image_matches=False)
        await seen(api, lambda: api.disconnects == 1)
        assert (api.read_calls, gate.is_open) == (0, False)
        api.client_connect(session_id=1)
        api.client_send(HELLO)
        assert await asyncio.wait_for(changes.get(), _GUARD_SEC) == TrayConnected(1)
        assert gate.is_open
    finally:
        await bridge.stop()


async def test_t101_refused_peers_are_counted_and_throttled(
    server: WindowsPipeServer, api: FakeNamedPipeApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    from unittest.mock import Mock

    from ogk_agent.platform.windows import pipe

    warn, pause = Mock(), Mock()
    clock = Mock(side_effect=[0.0] * 21 + [10.0] * 2)
    monkeypatch.setattr(pipe, "log", Mock(warning=warn), raising=False)
    monkeypatch.setattr(pipe, "sleep", pause, raising=False)
    monkeypatch.setattr(pipe, "monotonic", clock, raising=False)
    for _ in range(23):
        api.client_connect(image_matches=False)
    api.client_connect()
    connection = await asyncio.wait_for(server.accept(), _GUARD_SEC)
    assert [call.args for call in warn.call_args_list] == [("pipe_peer_refused",)] * 2
    assert [call.kwargs for call in warn.call_args_list] == [
        {"code": "peer_unverified", "count": 1},
        {"code": "peer_unverified", "count": 22},
    ]
    assert [call.args for call in pause.call_args_list] == [(0.05,)] * 3
    await connection.close()
