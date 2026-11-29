"""Exercise the WMI worker with a fake so thread behavior can be checked on any OS.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Thread, current_thread
from unittest.mock import Mock

import psutil
import pytest
from ogk_agent.platform.ports import ProcessStart
from ogk_agent.platform.windows import process_monitor as wmi_monitor


class FakeWmiSource:
    """Wait for instructions so tests can decide exactly when the worker receives an event."""

    def __init__(self, *, signal_ready: bool = True, startup_error: bool = False) -> None:
        self.signal_ready = signal_ready
        self.startup_error = startup_error
        self.messages: Queue[wmi_monitor.WmiStart | Exception] = Queue()
        self.worker: Thread | None = None
        self.closed_on: list[Thread] = []

    def watch(self, stop: Event, ready: Callable[[], None]) -> Iterator[wmi_monitor.WmiStart]:
        self.worker = current_thread()
        if self.startup_error:
            raise RuntimeError("private subscription details")
        if self.signal_ready:
            ready()
        while not stop.is_set():
            try:
                message = self.messages.get(timeout=0.01)
            except Empty:
                continue
            if isinstance(message, Exception):
                raise message
            yield message

    def close(self) -> None:
        self.closed_on.append(current_thread())


async def test_wmi_events_keep_order_and_use_psutil_creation_times(monkeypatch: pytest.MonkeyPatch) -> None:
    source = FakeWmiSource()
    monitor = wmi_monitor.WmiProcessMonitor(source=source)

    def process(pid: int) -> Mock:
        if pid == 102:
            raise psutil.NoSuchProcess(pid)
        return Mock(**{"create_time.return_value": 10.25 + pid})

    monkeypatch.setattr(psutil, "Process", process)
    await monitor.start()
    try:
        assert monitor.kind == "wmi"
        assert monitor.healthy()
        assert source.worker is not current_thread()
        source.messages.put({"pid": 103, "name": r"C:\Apps\first.exe"})
        source.messages.put({"pid": 102, "name": "already-gone.exe"})
        source.messages.put({"pid": 101, "name": "second.exe"})
        stream = monitor.events()
        async with asyncio.timeout(1):
            assert await anext(stream) == ProcessStart(103, "first.exe", 113.25)
            assert await anext(stream) == ProcessStart(101, "second.exe", 111.25)
    finally:
        await monitor.stop()


async def test_source_failure_marks_unhealthy_and_ends_events() -> None:
    source = FakeWmiSource()
    monitor = wmi_monitor.WmiProcessMonitor(source=source)
    await monitor.start()
    try:
        source.messages.put(RuntimeError("private event details"))
        async with asyncio.timeout(1):
            assert [event async for event in monitor.events()] == []
        assert not monitor.healthy()
        assert source.closed_on == [source.worker]
    finally:
        await monitor.stop()


async def test_stop_joins_worker_wakes_events_and_is_idempotent() -> None:
    source = FakeWmiSource()
    monitor = wmi_monitor.WmiProcessMonitor(source=source)
    await monitor.start()
    stream = monitor.events()
    waiting = asyncio.create_task(anext(stream))
    await asyncio.sleep(0)
    try:
        async with asyncio.timeout(1):
            await monitor.stop()
            await monitor.stop()
            with pytest.raises(StopAsyncIteration):
                await waiting
        assert source.worker is not None
        assert not source.worker.is_alive()
        assert source.closed_on == [source.worker]
        assert not monitor.healthy()
    finally:
        await monitor.stop()


async def test_start_times_out_when_source_never_signals(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wmi_monitor, "_START_TIMEOUT_SECONDS", 0.05)
    source = FakeWmiSource(signal_ready=False)
    monitor = wmi_monitor.WmiProcessMonitor(source=source)
    try:
        async with asyncio.timeout(1):
            with pytest.raises(RuntimeError, match=r"^wmi_unavailable$"):
                await monitor.start()
        assert not monitor.healthy()
    finally:
        await monitor.stop()
    assert source.closed_on == [source.worker]


async def test_start_hides_subscription_error_details() -> None:
    source = FakeWmiSource(startup_error=True)
    monitor = wmi_monitor.WmiProcessMonitor(source=source)
    try:
        with pytest.raises(RuntimeError, match=r"^wmi_unavailable$") as error:
            await monitor.start()
        assert error.value.__cause__ is None
        assert error.value.__context__ is None
        assert not monitor.healthy()
    finally:
        await monitor.stop()


async def test_restart_uses_a_fresh_stream_after_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(psutil, "Process", Mock(return_value=Mock(**{"create_time.return_value": 10.0})))
    source = FakeWmiSource()
    monitor = wmi_monitor.WmiProcessMonitor(source=source)
    await monitor.start()
    old_stream = monitor.events()
    async with asyncio.timeout(1):
        source.messages.put({"pid": 101, "name": "before.exe"})
        assert await anext(old_stream) == ProcessStart(101, "before.exe", 10.0)
    await monitor.stop()

    await monitor.start()
    try:
        source.messages.put({"pid": 102, "name": "after.exe"})
        async with asyncio.timeout(1):
            assert await anext(monitor.events()) == ProcessStart(102, "after.exe", 10.0)
            with pytest.raises(StopAsyncIteration):
                await anext(old_stream)
    finally:
        await monitor.stop()


def test_pid_reuse_refuses_path_and_termination(monkeypatch: pytest.MonkeyPatch) -> None:
    process = Mock(**{"create_time.return_value": 1_700_000_000.0})
    monkeypatch.setattr(psutil, "Process", Mock(return_value=process))
    monitor = wmi_monitor.WmiProcessMonitor()

    assert monitor.exe_path(101, 1_700_000_000.002) is None
    assert not monitor.terminate(101, 1_700_000_000.002)
    process.exe.assert_not_called()
    process.terminate.assert_not_called()
    process.kill.assert_not_called()


@pytest.mark.parametrize("pid", [0, 4, os.getpid()])
def test_protected_pid_is_refused_before_lookup(monkeypatch: pytest.MonkeyPatch, pid: int) -> None:
    process = Mock()
    monkeypatch.setattr(psutil, "Process", process)

    assert not wmi_monitor.WmiProcessMonitor().terminate(pid, 1.0)
    process.assert_not_called()


def test_exe_path_checks_creation_time_with_millisecond_tolerance(monkeypatch: pytest.MonkeyPatch) -> None:
    process = Mock(**{"create_time.return_value": 1.0, "exe.return_value": "/apps/game.exe"})
    monkeypatch.setattr(psutil, "Process", Mock(return_value=process))

    assert wmi_monitor.WmiProcessMonitor().exe_path(101, 1.0005) == Path("/apps/game.exe")
    process.exe.side_effect = psutil.AccessDenied(101)
    assert wmi_monitor.WmiProcessMonitor().exe_path(101, 1.0005) is None


def test_terminate_kills_after_timeout_and_checks_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    process = Mock(**{"create_time.return_value": 10.0})
    process.wait.side_effect = [psutil.TimeoutExpired(1), 0]
    monkeypatch.setattr(psutil, "Process", Mock(return_value=process))

    assert wmi_monitor.WmiProcessMonitor().terminate(101, 10.0)
    assert [call[0] for call in process.method_calls] == ["create_time", "terminate", "wait", "kill", "wait"]
    assert all(call.kwargs == {"timeout": 1} for call in process.wait.call_args_list)


def test_terminate_reports_psutil_errors_as_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    process = Mock(**{"create_time.return_value": 10.0, "terminate.side_effect": psutil.AccessDenied(101)})
    monkeypatch.setattr(psutil, "Process", Mock(return_value=process))

    assert not wmi_monitor.WmiProcessMonitor().terminate(101, 10.0)
    process.kill.assert_not_called()


def test_running_uses_only_pid_name_and_creation_time(monkeypatch: pytest.MonkeyPatch) -> None:
    process_iter = Mock(
        return_value=[
            Mock(info={"pid": 101, "name": r"C:\Apps\game.exe", "create_time": 1.25}),
            Mock(info={"pid": 102, "name": "unknown-time.exe", "create_time": None}),
            Mock(info={"pid": 103, "name": None, "create_time": 1.5}),
        ],
    )
    monkeypatch.setattr(psutil, "process_iter", process_iter)

    assert wmi_monitor.WmiProcessMonitor().running() == [ProcessStart(101, "game.exe", 1.25)]
    process_iter.assert_called_once_with(["pid", "name", "create_time"])


def test_exe_path_is_discarded_if_pid_changes_during_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    process = Mock(
        **{
            "create_time.return_value": 10.0,
            "exe.return_value": "/apps/replacement.exe",
            "is_running.return_value": False,
        },
    )
    monkeypatch.setattr(psutil, "Process", Mock(return_value=process))

    assert wmi_monitor.WmiProcessMonitor().exe_path(101, 10.0) is None


class _FakeComError:
    """Same attributes as `pywintypes.com_error`, so the check runs on every OS."""

    def __init__(self, hresult: int, excepinfo: object) -> None:
        self.hresult = hresult
        self.excepinfo = excepinfo


def test_a_wmi_timeout_is_recognised_inside_the_excepinfo_tuple() -> None:
    """Measured on Windows 10: NextEvent reports "no event yet" as a generic hresult plus a WMI status in excepinfo."""
    from ogk_agent.platform.windows.process_monitor import is_wmi_timeout

    timeout = _FakeComError(-2147352567, (0, "SWbemEventSource", "Timed out ", None, 0, -2147209215))
    assert is_wmi_timeout(timeout)
    assert is_wmi_timeout(_FakeComError(-2147209215, None))


def test_other_com_errors_are_not_timeouts() -> None:
    from ogk_agent.platform.windows.process_monitor import is_wmi_timeout

    assert not is_wmi_timeout(_FakeComError(-2147352567, (0, "SWbemPropertySet", "Not found ", None, 0, -2147217406)))
    assert not is_wmi_timeout(_FakeComError(-2147352567, None))
    assert not is_wmi_timeout(_FakeComError(-2147352567, (0, "short")))
    assert not is_wmi_timeout(object())
