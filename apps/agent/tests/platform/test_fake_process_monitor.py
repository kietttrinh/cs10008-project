from pathlib import Path

from ogk_agent.platform.fake.process_monitor import FakeProcessMonitor
from ogk_agent.platform.ports import ProcessStart


async def test_scripted_processes_are_reported_and_removed_on_termination(tmp_path: Path) -> None:
    monitor = FakeProcessMonitor()
    start = ProcessStart(100, "game.exe", 1.0)
    path = tmp_path / start.name
    monitor.paths[(start.pid, start.create_time)] = path
    monitor.emit(start)
    await monitor.start()
    events = monitor.events()
    try:
        assert await anext(events) == start
        assert monitor.running() == [start]
        assert monitor.exe_path(start.pid, start.create_time) == path
        assert monitor.exe_path(start.pid, 0.0) is None
        assert not monitor.terminate(start.pid, 0.0)
        assert monitor.terminate(start.pid, start.create_time)
        assert monitor.terminated == [(start.pid, 0.0), (start.pid, start.create_time)]
        assert monitor.running() == []
        assert monitor.exe_path(start.pid, start.create_time) is None
        assert monitor.kind == "fake"
        assert monitor.healthy()
        monitor.set_healthy(False)
        assert not monitor.healthy()
    finally:
        await monitor.stop()
        assert [event async for event in events] == []
        await monitor.stop()


async def test_reusing_a_pid_leaves_only_the_new_process(tmp_path: Path) -> None:
    monitor = FakeProcessMonitor()
    original = ProcessStart(100, "old.exe", 1.0)
    replacement = ProcessStart(100, "new.exe", 2.0)
    monitor.paths[(100, 1.0)] = tmp_path / original.name
    monitor.emit(original)
    monitor.paths[(100, 2.0)] = tmp_path / replacement.name
    monitor.emit(replacement)
    assert monitor.running() == [replacement]
    assert monitor.exe_path(100, 1.0) is None
    assert monitor.exe_path(100, 2.0) == tmp_path / replacement.name


async def test_scripted_session_and_owner_are_reported_unchanged(tmp_path: Path) -> None:
    """AppGuard tests rely on the fake handing back exactly the session and user they scripted."""
    monitor = FakeProcessMonitor()
    child = ProcessStart(100, "game.exe", 1.0, 1, r"PC\kid")
    unknown = ProcessStart(101, "odd.exe", 2.0)
    monitor.emit(child)
    monitor.emit(unknown)
    assert monitor.running() == [child, unknown]
    assert (unknown.session_id, unknown.user) == (None, None)
