"""Exercise the visible developer stand-in with the same events as the meter."""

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
        assert capsys.readouterr().out.splitlines() == [
            "dev_tray: lock reason=quota_exhausted code=lock_workstation_failed",
        ]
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
