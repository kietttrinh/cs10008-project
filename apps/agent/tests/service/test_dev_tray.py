"""Exercise the visible developer stand-in with the same events as the meter."""

import asyncio

import pytest
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service.bus_messages import (
    AppBlocked,
    GraceStarted,
    LockRequested,
    OfflineModeChanged,
    PolicyRejected,
    QuotaWarning,
    UnlockGranted,
)
from ogk_agent.service.dev_tray import flush_console_lines
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate


async def test_dev_tray_handles_events_only_while_running(capsys: pytest.CaptureFixture[str]) -> None:
    from ogk_agent.platform.fake.lock import FakeLocker
    from ogk_agent.service.dev_tray import DevTrayStandIn

    bus = EventBus()
    sessions = FakeSessionInfo(active=1)
    gate = EnforcementGate(sessions)
    gate.attach(bus)
    locker = FakeLocker()
    tray = DevTrayStandIn(bus, sessions, locker)
    request = LockRequested("quota_exhausted", "private-name")
    await bus.publish(request)
    await tray.start()
    await tray.start()
    assert gate.is_open
    capsys.readouterr()
    for event in (
        request,
        GraceStarted(60, "quota_exhausted"),
        QuotaWarning(1),
        UnlockGranted("private-id"),
        PolicyRejected("malformed", None),
        OfflineModeChanged("degraded_safe"),
        AppBlocked("game.exe", "games", "app_blocked", "private-name"),
    ):
        await bus.publish(event)
    assert locker.calls == 1
    flush_console_lines()
    assert capsys.readouterr().out.splitlines() == [
        "dev_tray: lock reason=quota_exhausted",
        "dev_tray: grace seconds=60 reason=quota_exhausted",
        "dev_tray: quota_warning minutes_left=1",
        "dev_tray: unlock_granted",
        "dev_tray: policy_rejected code=malformed",
        "dev_tray: offline_mode_changed mode=degraded_safe",
        "dev_tray: app_blocked name=game.exe reason=app_blocked category=games",
    ]
    await tray.stop()
    assert not gate.is_open
    await bus.publish(request)
    assert locker.calls == 1


async def test_console_activity_reports_idle_and_desktop_transitions() -> None:
    import os

    from ogk_agent.platform.fake.lock import FakeLocker
    from ogk_agent.service.bus_messages import PowerEvent, SessionChanged, UserInput
    from ogk_agent.service.dev_tray import DevTrayStandIn

    bus = EventBus()
    events: list[object] = []

    async def record(event: object) -> None:
        events.append(event)

    for kind in (PowerEvent, SessionChanged, UserInput):
        bus.subscribe(kind, record)
    locker = FakeLocker()
    sessions = FakeSessionInfo(active=1, pids={os.getpid(): 1})
    tray = DevTrayStandIn(bus, sessions, locker, activity=locker.sample_activity)
    await tray.start()
    try:
        locker.idle_sec = 301
        await tray.sample_activity()
        locker.idle_sec = None
        await tray.sample_activity()
        await tray.sample_activity()
        locker.idle_sec = 0
        locker.sleep_sec = 300
        await tray.sample_activity()
        assert events == [
            UserInput(301),
            SessionChanged("lock", 1),
            PowerEvent("resume"),
            SessionChanged("unlock", 1),
            UserInput(0),
        ]
    finally:
        await tray.stop()


async def test_dev_console_in_a_different_session_cannot_lock() -> None:
    import os

    from ogk_agent.platform.fake.lock import FakeLocker
    from ogk_agent.service.dev_tray import DevTrayStandIn

    bus = EventBus()
    sessions = FakeSessionInfo(active=1, pids={os.getpid(): 2})
    gate = EnforcementGate(sessions)
    gate.attach(bus)
    locker = FakeLocker()
    tray = DevTrayStandIn(bus, sessions, locker, activity=locker.sample_activity)
    await tray.start()
    try:
        assert not gate.is_open
        await bus.publish(LockRequested("quota_exhausted", "parent"))
        assert locker.calls == 0
    finally:
        await tray.stop()


async def test_dev_tray_reports_a_failed_lock_on_one_line(capsys: pytest.CaptureFixture[str]) -> None:
    from ogk_agent.service.dev_tray import DevTrayStandIn

    class FailingLocker:
        def lock(self) -> None:
            raise OSError("private detail")

    bus = EventBus()
    tray = DevTrayStandIn(bus, FakeSessionInfo(active=1), FailingLocker())
    await tray.start()
    capsys.readouterr()
    try:
        await bus.publish(LockRequested("quota_exhausted", "parent"))
        flush_console_lines()
        assert capsys.readouterr().out.splitlines() == [
            "dev_tray: lock reason=quota_exhausted code=lock_workstation_failed",
        ]
    finally:
        await tray.stop()


async def test_t031_a_locked_desktop_does_not_use_up_the_demo_lock_limit() -> None:
    """The meter repeats its request every 2 s; the second lock must be kept for after the unlock."""
    import os

    from ogk_agent.platform.fake.lock import FakeLocker
    from ogk_agent.service.dev_tray import DevTrayStandIn

    bus = EventBus()
    sessions = FakeSessionInfo(active=1, pids={os.getpid(): 1})
    EnforcementGate(sessions).attach(bus)
    locker = FakeLocker()
    tray = DevTrayStandIn(bus, sessions, locker, activity=locker.sample_activity, max_locks=2)
    request = LockRequested("quota_exhausted", "x")
    await tray.start()
    try:
        await bus.publish(request)
        locker.idle_sec = None  # Windows is now locked
        await tray.sample_activity()
        await bus.publish(request)
        await bus.publish(request)
        assert locker.calls == 1
        locker.idle_sec = 0  # the tester signed in again
        await tray.sample_activity()
        await bus.publish(request)
        assert locker.calls == 2
    finally:
        await tray.stop()


async def test_demo_lock_limit_lets_the_tester_get_back_in(capsys: pytest.CaptureFixture[str]) -> None:
    """With a limit of 2, the third lock request is skipped and says so: the tester can unlock and press Ctrl+C."""
    from ogk_agent.platform.fake.lock import FakeLocker
    from ogk_agent.service.dev_tray import DevTrayStandIn

    bus = EventBus()
    sessions = FakeSessionInfo(active=1)
    EnforcementGate(sessions).attach(bus)
    locker = FakeLocker()
    tray = DevTrayStandIn(bus, sessions, locker, max_locks=2)
    await tray.start()
    capsys.readouterr()
    for _ in range(4):
        await bus.publish(LockRequested("quota_exhausted", "x"))
    assert locker.calls == 2
    flush_console_lines()
    lines = capsys.readouterr().out.splitlines()
    assert lines.count("dev_tray: lock reason=quota_exhausted") == 2
    assert lines.count("dev_tray: lock_skipped reason=demo_limit") == 2
    await tray.stop()


def test_the_demo_lock_limit_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    from ogk_agent.service.dev_tray import max_locks_from_environment

    monkeypatch.delenv("OGK_DEV_MAX_LOCKS", raising=False)
    assert max_locks_from_environment() is None
    monkeypatch.setenv("OGK_DEV_MAX_LOCKS", "2")
    assert max_locks_from_environment() == 2
    for bad in ("", "x", "-1", "0", "1000000"):
        monkeypatch.setenv("OGK_DEV_MAX_LOCKS", bad)
        assert max_locks_from_environment() is None


def test_current_session_as_console_answers_with_the_session_of_this_process() -> None:
    """Over Remote Desktop the person sits in session 1 while the physical console is session 2."""
    import os

    from ogk_agent.service.dev_tray import CurrentSessionAsConsole

    real = FakeSessionInfo(active=2, pids={os.getpid(): 1, 4242: 2})
    wrapped = CurrentSessionAsConsole(real)
    assert wrapped.active_console_session() == 1  # the "console" is wherever this demo runs
    assert wrapped.session_of_pid(4242) == 2  # every other question still goes to Windows
    assert real.active_console_session() == 2


async def test_dev_tray_connects_over_remote_desktop_only_when_asked(
    capsys: pytest.CaptureFixture[str],
) -> None:
    import os

    from ogk_agent.platform.fake.lock import FakeLocker
    from ogk_agent.service.dev_tray import CurrentSessionAsConsole, DevTrayStandIn

    real = FakeSessionInfo(active=2, pids={os.getpid(): 1})
    # Without the switch the stand-in refuses (the console belongs to someone else): the NT1 gate stays closed.
    bus = EventBus()
    gate = EnforcementGate(real)
    gate.attach(bus)
    activity = lambda: (0, None)  # noqa: E731 - a stand-in for the Windows idle reading
    await DevTrayStandIn(bus, real, FakeLocker(), activity=activity).start()
    assert not gate.is_open
    flush_console_lines()
    assert "console_session_required" in capsys.readouterr().out
    # With the switch the same machine behaves as if this session were the console.
    wrapped = CurrentSessionAsConsole(real)
    bus2 = EventBus()
    gate2 = EnforcementGate(wrapped)
    gate2.attach(bus2)
    tray = DevTrayStandIn(bus2, wrapped, FakeLocker(), activity=activity)
    await tray.start()
    assert gate2.is_open
    await tray.stop()


def test_a_stalled_console_cannot_block_the_caller() -> None:
    """Windows pauses every program that writes to a console while the user has clicked in it (QuickEdit).

    Found on the test machine: the agent printed from its event loop, so a click in the window froze the
    quota clock and the lock until Enter was pressed. Lines now go to a queue that a helper thread prints.
    """
    import threading

    from ogk_agent.service.dev_tray import ConsoleLines

    release = threading.Event()
    written: list[str] = []

    def stalled_sink(line: str) -> None:
        release.wait(5)  # the console is paused: this call does not return
        written.append(line)

    lines = ConsoleLines(stalled_sink)
    for number in range(50):
        lines.write(f"line {number}")  # returns at once although the sink is stuck
    release.set()
    assert lines.flush(5)
    assert written == [f"line {number}" for number in range(50)]  # nothing lost, order kept


def test_a_full_queue_drops_the_newest_lines_and_never_blocks() -> None:
    import threading

    from ogk_agent.service.dev_tray import ConsoleLines

    release = threading.Event()
    written: list[str] = []

    def stalled_sink(line: str) -> None:
        release.wait(5)
        written.append(line)

    lines = ConsoleLines(stalled_sink, capacity=3)
    for number in range(20):
        lines.write(f"line {number}")
    release.set()
    assert lines.flush(5)
    assert len(written) <= 4  # one in flight plus the three the queue could hold
    assert written[0] == "line 0"


async def test_the_dev_tray_prints_through_the_queue_so_a_paused_console_cannot_stop_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The real messages (grace, lock, app blocked) go through `ConsoleLines`, not straight to the console."""
    import threading

    from ogk_agent.platform.fake.lock import FakeLocker
    from ogk_agent.service import dev_tray as dev_tray_module
    from ogk_agent.service.dev_tray import ConsoleLines, DevTrayStandIn

    release = threading.Event()
    written: list[str] = []

    def stalled_sink(line: str) -> None:
        release.wait(5)
        written.append(line)

    monkeypatch.setattr(dev_tray_module, "_CONSOLE", ConsoleLines(stalled_sink))
    bus = EventBus()
    sessions = FakeSessionInfo(active=1)
    EnforcementGate(sessions).attach(bus)
    tray = DevTrayStandIn(bus, sessions, FakeLocker())
    await tray.start()
    for _ in range(5):  # would hang here if the tray printed straight to a stuck console
        await asyncio.wait_for(bus.publish(QuotaWarning(1)), 1)
    release.set()
    assert dev_tray_module._CONSOLE.flush(5)
    assert written == ["dev_tray: quota_warning minutes_left=1"] * 5
    await tray.stop()


async def test_a_stalled_event_loop_is_reported_with_its_length(capsys: pytest.CaptureFixture[str]) -> None:
    """The demo must show WHERE a delay comes from: the agent's own loop, or the console and the person."""
    from ogk_agent.platform.fake.lock import FakeLocker
    from ogk_agent.service.dev_tray import DevTrayStandIn

    sessions = FakeSessionInfo(active=1)
    tray = DevTrayStandIn(EventBus(), sessions, FakeLocker())
    capsys.readouterr()
    tray.note_loop_gap(1.1)  # the normal one-second poll: silent
    tray.note_loop_gap(4.2)  # something blocked the agent's event loop for about three seconds
    flush_console_lines()
    assert capsys.readouterr().out.splitlines() == ["dev_tray: event_loop_stall seconds=3.2"]


def test_console_lines_carry_a_time_stamp_only_when_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    from ogk_agent.service.dev_tray import stamp

    monkeypatch.delenv("OGK_DEV_TIMESTAMPS", raising=False)
    assert stamp("dev_tray: lock") == "dev_tray: lock"
    monkeypatch.setenv("OGK_DEV_TIMESTAMPS", "1")
    stamped = stamp("dev_tray: lock")
    assert stamped.endswith(" dev_tray: lock")
    assert stamped[2] == ":" and stamped[5] == ":" and stamped[8] == "."  # HH:MM:SS.mmm
