import asyncio
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import psutil
import pytest
from ogk_agent.platform import polling_monitor
from ogk_agent.platform.fake.process_handles import FakeProcessHandleApi
from ogk_agent.platform.polling_monitor import PollingProcessMonitor
from ogk_agent.platform.ports import ProcessStart
from structlog.testing import capture_logs


async def test_detects_and_terminates_a_real_child() -> None:
    monitor = PollingProcessMonitor(interval=0.05)
    try:
        await monitor.start()
    except PermissionError as exc:
        pytest.skip(f"OS process enumeration denied: {exc}")
    events = monitor.events()
    child = None
    try:
        child = await asyncio.to_thread(subprocess.Popen, [sys.executable, "-c", "import time; time.sleep(30)"])
        async with asyncio.timeout(3):
            async for start in events:
                if start.pid == child.pid:
                    break
            else:
                raise AssertionError("monitor stopped before reporting the child")
        assert start in monitor.running()
        assert start.create_time == psutil.Process(child.pid).create_time()
        assert monitor.exe_path(child.pid, start.create_time) == Path(psutil.Process(child.pid).exe())
        assert monitor.exe_path(child.pid, start.create_time - 1) is None
        assert not await asyncio.to_thread(monitor.terminate, child.pid, start.create_time - 1)
        assert child.poll() is None
        assert await asyncio.to_thread(monitor.terminate, child.pid, start.create_time)
        await asyncio.to_thread(child.wait, 3)  # Windows ends a process shortly after accepting the request.
        assert not any(process.pid == child.pid for process in monitor.running())
        assert monitor.kind == "poll"
        assert monitor.healthy()
    finally:
        if child is not None:
            if child.poll() is None:
                child.kill()
            await asyncio.to_thread(child.wait)
        await monitor.stop()
        assert [event async for event in events] == []
        assert not monitor.healthy()
        await monitor.stop()


async def test_a_reused_pid_is_reported_as_a_new_start(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [SimpleNamespace(info={"pid": 100, "name": "old.exe", "create_time": 1.0, "username": r"PC\kid"})]

    def process_iter(attrs: list[str]) -> Iterator[SimpleNamespace]:
        assert attrs == ["pid", "name", "create_time", "username"]
        return iter(rows)

    process_iter.cache_clear = lambda: None  # type: ignore[attr-defined]
    monkeypatch.setattr(psutil, "process_iter", process_iter)
    monitor = PollingProcessMonitor(interval=0.01, session_lookup=lambda _pid: 1)
    await monitor.start()
    try:
        rows[:] = [SimpleNamespace(info={"pid": 100, "name": "new.exe", "create_time": 2.0, "username": r"PC\kid"})]
        events = monitor.events()
        assert await asyncio.wait_for(anext(events), 3) == ProcessStart(100, "new.exe", 2.0, 1, r"PC\kid")
        await events.aclose()
    finally:
        await monitor.stop()


@pytest.mark.parametrize("pid", [-1, 0, 4, os.getpid()])
def test_f2_2_polling_refuses_system_and_own_pids_before_lookup(monkeypatch: pytest.MonkeyPatch, pid: int) -> None:
    """The fake process matches the creation time, so only the PID guard can refuse it."""
    process = Mock(return_value=Mock(**{"create_time.return_value": 1.0}))
    monkeypatch.setattr(psutil, "Process", process)

    assert not PollingProcessMonitor(handle_api=None).terminate(pid, 1.0)
    process.assert_not_called()


def _forbid_psutil_lookup(monkeypatch: pytest.MonkeyPatch) -> Mock:
    process = Mock(side_effect=AssertionError("the PID must not be looked up through psutil"))
    monkeypatch.setattr(psutil, "Process", process)
    return process


def test_f2_2_polling_ends_through_the_handle_api(monkeypatch: pytest.MonkeyPatch) -> None:
    """One handle for the check and the kill leaves no gap in which the PID can be reused."""
    process = _forbid_psutil_lookup(monkeypatch)
    api = FakeProcessHandleApi({100: 1.0})
    assert PollingProcessMonitor(handle_api=api).terminate(100, 1.0)
    assert api.terminated == [100]
    assert api.open_handles == 0
    process.assert_not_called()


def test_f2_2_polling_refused_handle_never_falls_back_to_psutil(monkeypatch: pytest.MonkeyPatch) -> None:
    process = _forbid_psutil_lookup(monkeypatch)
    api = FakeProcessHandleApi({100: 1.0}, deny_open=True)
    assert not PollingProcessMonitor(handle_api=api).terminate(100, 1.0)
    assert api.opened == [100]
    process.assert_not_called()


def test_f2_2_polling_chooses_the_available_handle_api_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Production passes no argument: on Windows that must select the handle path by itself."""
    _forbid_psutil_lookup(monkeypatch)
    api = FakeProcessHandleApi({100: 1.0})
    monkeypatch.setattr(polling_monitor, "available_handle_api", lambda: api)
    assert PollingProcessMonitor().terminate(100, 1.0)
    assert api.terminated == [100]


@pytest.mark.parametrize("pid", [-1, 0, 4, os.getpid()])
def test_f2_2_polling_refuses_protected_pids_before_opening_a_handle(pid: int) -> None:
    api = FakeProcessHandleApi({pid: 1.0})
    assert not PollingProcessMonitor(handle_api=api).terminate(pid, 1.0)
    assert api.opened == []


@pytest.mark.parametrize("replacement", [False, True])
def test_force_kill_only_targets_the_original_process(monkeypatch: pytest.MonkeyPatch, replacement: bool) -> None:
    calls: list[str] = []

    class Process:
        def __init__(self, pid: int) -> None:
            assert pid == 100

        def create_time(self) -> float:
            return 1.0

        def terminate(self) -> None:
            calls.append("terminate")

        def wait(self, timeout: float) -> None:
            assert timeout == 1
            if "kill" not in calls:
                raise psutil.TimeoutExpired(timeout)

        def is_running(self) -> bool:
            return not replacement

        def kill(self) -> None:
            calls.append("kill")

    monkeypatch.setattr(psutil, "Process", Process)
    assert PollingProcessMonitor(handle_api=None).terminate(100, 1.0)
    assert calls == (["terminate"] if replacement else ["terminate", "kill"])


def test_b2_running_reports_the_session_and_the_owner(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [
        SimpleNamespace(info={"pid": 100, "name": "game.exe", "create_time": 1.0, "username": r"PC\kid"}),
        SimpleNamespace(info={"pid": 4, "name": "svc.exe", "create_time": 2.0, "username": None}),
        SimpleNamespace(info={"pid": 101, "name": "odd.exe", "create_time": 3.0, "username": ""}),
    ]

    def process_iter(_attrs: list[str]) -> Iterator[SimpleNamespace]:
        return iter(rows)

    process_iter.cache_clear = lambda: None  # type: ignore[attr-defined]
    monkeypatch.setattr(psutil, "process_iter", process_iter)
    sessions = {100: 1, 4: 0}
    monitor = PollingProcessMonitor(session_lookup=sessions.get)
    assert monitor.running() == [
        ProcessStart(100, "game.exe", 1.0, 1, r"PC\kid"),
        ProcessStart(4, "svc.exe", 2.0, 0, None),  # owner unreadable: stays None, never guessed
        ProcessStart(101, "odd.exe", 3.0, None, None),  # unknown session and an empty owner
    ]


async def test_a_flood_of_starts_is_bounded_and_the_overflow_is_counted(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unbounded queue grows without limit while the consumer is busy hashing."""
    rows: list[SimpleNamespace] = []

    def process_iter(_attrs: list[str]) -> Iterator[SimpleNamespace]:
        return iter(rows)

    process_iter.cache_clear = lambda: None  # type: ignore[attr-defined]
    monkeypatch.setattr(psutil, "process_iter", process_iter)
    monitor = PollingProcessMonitor(interval=0.01, max_pending=2, session_lookup=lambda _pid: 1)
    await monitor.start()
    try:
        with capture_logs() as logs:
            rows[:] = [
                SimpleNamespace(info={"pid": pid, "name": f"p{pid}.exe", "create_time": float(pid), "username": "kid"})
                for pid in range(1, 6)
            ]
            for _ in range(300):  # wait up to 3 s for the overflow to be counted
                if monitor.dropped_events >= 3:
                    break
                await asyncio.sleep(0.01)
            assert monitor.dropped_events == 3
        assert [log["event"] for log in logs] == ["process_events_dropped"]
        events = monitor.events()
        assert [(await anext(events)).pid for _ in range(2)] == [1, 2]
        await events.aclose()
    finally:
        await monitor.stop()


@pytest.mark.parametrize("still_running", [True, False])
def test_s9_the_path_is_discarded_if_the_pid_changed_owner_during_the_lookup(
    monkeypatch: pytest.MonkeyPatch, still_running: bool
) -> None:
    class Process:
        def __init__(self, pid: int) -> None:
            assert pid == 100

        def create_time(self) -> float:
            return 1.0

        def exe(self) -> str:
            return "/apps/game.exe"

        def is_running(self) -> bool:
            return still_running

    monkeypatch.setattr(psutil, "Process", Process)
    expected = Path("/apps/game.exe") if still_running else None
    assert PollingProcessMonitor().exe_path(100, 1.0) == expected
