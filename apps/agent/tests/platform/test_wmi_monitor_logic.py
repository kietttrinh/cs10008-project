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
from ogk_agent.platform import polling_monitor
from ogk_agent.platform.ports import ProcessStart
from ogk_agent.platform.windows import process_monitor as wmi_monitor


@pytest.fixture(autouse=True)
def unknown_session_for_fake_pids(monkeypatch: pytest.MonkeyPatch) -> None:
    """The logic tests use invented PIDs: on Windows the real session lookup would answer 0 for them.

    `default_session_lookup` reads this module-level object, so replacing it keeps the tests
    identical on every OS (found when the suite first ran on the Windows 10 machine).
    """
    from types import SimpleNamespace

    from ogk_agent.platform.windows import process_identity

    monkeypatch.setattr(process_identity, "_wts", SimpleNamespace(session_of_pid=lambda _pid: None))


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
    monitor = wmi_monitor.WmiProcessMonitor(source=source, session_lookup=lambda pid: pid - 100)

    def process(pid: int) -> Mock:
        if pid == 102:
            raise psutil.NoSuchProcess(pid)
        return Mock(**{"create_time.return_value": 10.25 + pid, "username.return_value": rf"PC\user{pid}"})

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
            assert await anext(stream) == ProcessStart(103, "first.exe", 113.25, 3, r"PC\user103")
            assert await anext(stream) == ProcessStart(101, "second.exe", 111.25, 1, r"PC\user101")
    finally:
        await monitor.stop()


async def test_f2_1_wmi_name_cut_to_15_characters_is_replaced_by_the_full_image_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The kernel short name of the start trace can be cut (RobloxPlayerBeta.exe -> RobloxPlayerBet).
    source = FakeWmiSource()
    monitor = wmi_monitor.WmiProcessMonitor(source=source, session_lookup=lambda _pid: 1)
    full = Mock(
        **{
            "create_time.return_value": 5.0,
            "username.return_value": r"PC\kid",
            "name.return_value": "RobloxPlayerBeta.exe",
        }
    )
    monkeypatch.setattr(psutil, "Process", lambda _pid: full)
    await monitor.start()
    try:
        source.messages.put({"pid": 200, "name": "RobloxPlayerBet"})
        async with asyncio.timeout(1):
            event = await anext(monitor.events())
        assert event.name == "RobloxPlayerBeta.exe"
    finally:
        await monitor.stop()


async def test_f2_1_wmi_name_is_kept_when_psutil_cannot_read_the_image_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = FakeWmiSource()
    monitor = wmi_monitor.WmiProcessMonitor(source=source, session_lookup=lambda _pid: 1)
    denied = Mock(**{"create_time.return_value": 5.0, "username.return_value": r"PC\kid"})
    denied.name.side_effect = psutil.AccessDenied(300)
    monkeypatch.setattr(psutil, "Process", lambda _pid: denied)
    await monitor.start()
    try:
        source.messages.put({"pid": 300, "name": "game.exe"})
        async with asyncio.timeout(1):
            event = await anext(monitor.events())
        assert event.name == "game.exe"
    finally:
        await monitor.stop()


async def test_f2_1_os_error_while_reading_the_name_does_not_end_the_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = FakeWmiSource()
    monitor = wmi_monitor.WmiProcessMonitor(source=source, session_lookup=lambda _pid: 1)

    def process(pid: int) -> Mock:
        item = Mock(**{"create_time.return_value": 5.0 + pid, "username.return_value": r"PC\kid"})
        item.name.side_effect = OSError("windows error 5") if pid == 400 else None
        item.name.return_value = f"p{pid}.exe"
        return item

    monkeypatch.setattr(psutil, "Process", process)
    await monitor.start()
    try:
        source.messages.put({"pid": 400, "name": "first.exe"})
        source.messages.put({"pid": 401, "name": "second.exe"})
        stream = monitor.events()
        async with asyncio.timeout(1):
            assert (await anext(stream)).name == "first.exe"  # the traced name is the fallback
            assert (await anext(stream)).name == "p401.exe"  # and the stream is still alive
        assert monitor.healthy()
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
    monitor = wmi_monitor.WmiProcessMonitor(handle_api=None)  # the psutil path, also on a Windows machine

    assert monitor.exe_path(101, 1_700_000_000.002) is None
    assert not monitor.terminate(101, 1_700_000_000.002)
    process.exe.assert_not_called()
    process.terminate.assert_not_called()
    process.kill.assert_not_called()


@pytest.mark.parametrize("pid", [0, 4, os.getpid()])
def test_protected_pid_is_refused_before_lookup(monkeypatch: pytest.MonkeyPatch, pid: int) -> None:
    process = Mock()
    monkeypatch.setattr(psutil, "Process", process)

    assert not wmi_monitor.WmiProcessMonitor(handle_api=None).terminate(pid, 1.0)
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

    assert wmi_monitor.WmiProcessMonitor(handle_api=None).terminate(101, 10.0)
    assert [call[0] for call in process.method_calls] == ["create_time", "terminate", "wait", "kill", "wait"]
    assert all(call.kwargs == {"timeout": 1} for call in process.wait.call_args_list)


def test_terminate_reports_psutil_errors_as_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    process = Mock(**{"create_time.return_value": 10.0, "terminate.side_effect": psutil.AccessDenied(101)})
    monkeypatch.setattr(psutil, "Process", Mock(return_value=process))

    assert not wmi_monitor.WmiProcessMonitor(handle_api=None).terminate(101, 10.0)
    process.kill.assert_not_called()


def test_running_uses_only_pid_name_and_creation_time(monkeypatch: pytest.MonkeyPatch) -> None:
    process_iter = Mock(
        return_value=[
            Mock(info={"pid": 101, "name": r"C:\Apps\game.exe", "create_time": 1.25, "username": r"PC\kid"}),
            Mock(info={"pid": 102, "name": "unknown-time.exe", "create_time": None, "username": None}),
            Mock(info={"pid": 103, "name": None, "create_time": 1.5, "username": None}),
        ],
    )
    monkeypatch.setattr(psutil, "process_iter", process_iter)

    monitor = wmi_monitor.WmiProcessMonitor(session_lookup=lambda pid: 1)
    assert monitor.running() == [ProcessStart(101, "game.exe", 1.25, 1, r"PC\kid")]
    process_iter.assert_called_once_with(["pid", "name", "create_time", "username"])


class CachingProcessIter:
    """Like psutil.process_iter: it keeps handing out the objects it built until the cache is cleared."""

    def __init__(self) -> None:
        self.alive: list[Mock] = []
        self.locked_while_iterating: list[bool] = []
        self._cached: list[Mock] | None = None

    def __call__(self, _attrs: list[str]) -> Iterator[Mock]:
        if self._cached is None:
            self._cached = list(self.alive)
        for process in self._cached:
            self.locked_while_iterating.append(polling_monitor._PROCESS_SCAN_LOCK.locked())
            yield process

    def cache_clear(self) -> None:
        assert polling_monitor._PROCESS_SCAN_LOCK.locked(), "cache_clear ran outside the scan lock"
        self._cached = None


def test_f2_2_wmi_running_forgets_cached_processes_so_a_reused_pid_is_current(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cached object keeps the old creation time, and the identity check would then skip the new process."""
    process_iter = CachingProcessIter()
    monkeypatch.setattr(psutil, "process_iter", process_iter)
    monitor = wmi_monitor.WmiProcessMonitor(session_lookup=lambda _pid: 1)
    process_iter.alive = [Mock(info={"pid": 101, "name": "old.exe", "create_time": 1.0, "username": "kid"})]
    assert monitor.running() == [ProcessStart(101, "old.exe", 1.0, 1, "kid")]
    process_iter.alive = [Mock(info={"pid": 101, "name": "new.exe", "create_time": 2.0, "username": "kid"})]
    assert monitor.running() == [ProcessStart(101, "new.exe", 2.0, 1, "kid")]


@pytest.mark.parametrize("monitor_class", [wmi_monitor.WmiProcessMonitor, polling_monitor.PollingProcessMonitor])
def test_f2_2_both_monitors_scan_under_the_same_lock(
    monkeypatch: pytest.MonkeyPatch,
    monitor_class: type[wmi_monitor.WmiProcessMonitor] | type[polling_monitor.PollingProcessMonitor],
) -> None:
    """Clearing the shared cache while the other monitor iterates it must be impossible."""
    process_iter = CachingProcessIter()
    process_iter.alive = [Mock(info={"pid": 101, "name": "game.exe", "create_time": 1.0, "username": "kid"})]
    monkeypatch.setattr(psutil, "process_iter", process_iter)

    assert len(monitor_class(session_lookup=lambda _pid: 1).running()) == 1
    assert process_iter.locked_while_iterating == [True]
    assert not polling_monitor._PROCESS_SCAN_LOCK.locked()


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


async def test_b2_an_unreadable_owner_or_session_stays_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    """The owner can be refused (protected process) or odd: None, so AppGuard keeps the process."""
    source = FakeWmiSource()
    monitor = wmi_monitor.WmiProcessMonitor(source=source, session_lookup=lambda pid: None)

    def process(pid: int) -> Mock:
        if pid == 101:
            return Mock(**{"create_time.return_value": 5.0, "username.side_effect": psutil.AccessDenied(pid)})
        return Mock(**{"create_time.return_value": 6.0, "username.return_value": Mock()})  # not a string

    monkeypatch.setattr(psutil, "Process", process)
    await monitor.start()
    try:
        source.messages.put({"pid": 101, "name": "a.exe"})
        source.messages.put({"pid": 102, "name": "b.exe"})
        stream = monitor.events()
        async with asyncio.timeout(1):
            assert await anext(stream) == ProcessStart(101, "a.exe", 5.0, None, None)
            assert await anext(stream) == ProcessStart(102, "b.exe", 6.0, None, None)
    finally:
        await monitor.stop()


async def test_a_flood_of_wmi_events_is_bounded_and_the_overflow_is_counted(monkeypatch: pytest.MonkeyPatch) -> None:
    """The WMI thread must never grow an unbounded queue while AppGuard is busy; a drop is only counted."""
    from structlog.testing import capture_logs

    monkeypatch.setattr(psutil, "Process", lambda pid: Mock(**{"create_time.return_value": float(pid)}))
    source = FakeWmiSource()
    monitor = wmi_monitor.WmiProcessMonitor(source=source, session_lookup=lambda _pid: None, max_pending=2)
    await monitor.start()
    try:
        with capture_logs() as logs:
            for pid in range(1, 6):
                source.messages.put({"pid": pid, "name": f"p{pid}.exe"})
            for _ in range(300):  # wait up to 3 s for the overflow to be counted
                if monitor.dropped_events >= 3:
                    break
                await asyncio.sleep(0.01)
            assert monitor.dropped_events == 3
        assert [log["event"] for log in logs] == ["process_events_dropped"]
        stream = monitor.events()
        assert [(await anext(stream)).pid for _ in range(2)] == [1, 2]
    finally:
        await monitor.stop()
        assert [event async for event in monitor.events()] == []
