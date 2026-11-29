import asyncio
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import psutil
import pytest
from ogk_agent.platform.polling_monitor import PollingProcessMonitor
from ogk_agent.platform.ports import ProcessStart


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
    rows = [SimpleNamespace(info={"pid": 100, "name": "old.exe", "create_time": 1.0})]

    def process_iter(attrs: list[str]) -> Iterator[SimpleNamespace]:
        assert attrs == ["pid", "name", "create_time"]
        return iter(rows)

    process_iter.cache_clear = lambda: None  # type: ignore[attr-defined]
    monkeypatch.setattr(psutil, "process_iter", process_iter)
    monitor = PollingProcessMonitor(interval=0.01)
    await monitor.start()
    try:
        rows[:] = [SimpleNamespace(info={"pid": 100, "name": "new.exe", "create_time": 2.0})]
        events = monitor.events()
        assert await asyncio.wait_for(anext(events), 3) == ProcessStart(100, "new.exe", 2.0)
        await events.aclose()
    finally:
        await monitor.stop()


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
    assert PollingProcessMonitor().terminate(100, 1.0)
    assert calls == (["terminate"] if replacement else ["terminate", "kill"])
