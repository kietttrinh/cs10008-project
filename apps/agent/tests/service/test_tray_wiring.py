"""How the production agent wires the pipe, the bridge and the lock screen (T-015).

Owner: SV-Client · Task: T-090
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from ogk_agent.modules.lock_coordinator import LockCoordinator, LockState
from ogk_agent.modules.tray_bridge import TrayBridge
from ogk_agent.modules.tray_supervisor import TraySupervisor
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.lock_screen import FakeTrayLauncher
from ogk_agent.platform.fake.pipe import FakePipeConnection, FakePipeServer
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service import agent as agent_module
from ogk_agent.service import tray_wiring
from ogk_agent.service.bus_messages import LockRequested, QuotaWarning, SessionChanged, TrayLost
from ogk_core.protocol import ipc

from apps.agent.tests.modules.test_tray_bridge import until


@pytest.fixture(autouse=True)
def configure_builder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agent_module, "service_data_dir", lambda **_: tmp_path)
    monkeypatch.setattr(agent_module, "_production_session_info", lambda _platform: FakeSessionInfo(active=1))
    monkeypatch.setattr(agent_module, "configure_logging", lambda _path: None)


def build(server: FakePipeServer, platform: str = "win32", *, dev_tray: bool = False) -> agent_module.Agent:
    return agent_module.build_production_agent(
        platform=platform,
        dns_configurator=FakeDnsConfigurator(),
        pipe_server=lambda: server,
        dev_tray=dev_tray,
    )


def names(agent: agent_module.Agent) -> list[str]:
    return [module.name for module in agent.modules]


def module_of[T](agent: agent_module.Agent, kind: type[T]) -> T:
    return next(module for module in agent.modules if isinstance(module, kind))


async def connect(
    server: FakePipeServer, *, pid: int | None = None, creation_time: int | None = None
) -> FakePipeConnection:
    client = server.connect(1, peer_pid=pid, peer_creation_time=creation_time)
    client.client_send_message(ipc.Hello(session_id=1, tray_version="1"))
    return client


def test_f1_1_the_default_wires_the_coordinator_after_the_bridge() -> None:
    # Modules stop in reverse order: the coordinator clears the screen while the pipe still works.
    assert names(build(FakePipeServer()))[-3:] == ["tray_bridge", "tray_supervisor", "lock_coordinator"]


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_nt1_other_systems_serve_no_pipe(platform: str) -> None:
    assert "tray_bridge" not in names(build(FakePipeServer(), platform))


def test_nt1_the_developer_tray_replaces_the_pipe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agent_module, "_make_dev_tray", lambda *_: _Named())

    def forbidden() -> FakePipeServer:
        raise AssertionError("the developer tray run must not open a pipe")

    agent = agent_module.build_production_agent(
        platform="win32", dns_configurator=FakeDnsConfigurator(), pipe_server=forbidden, dev_tray=True
    )
    assert names(agent)[0] == "dev_tray"
    assert "tray_bridge" not in names(agent)


class _Named:
    name = "dev_tray"


@pytest.mark.skipif(sys.platform == "win32", reason="checks that no pywin32 pipe module is needed elsewhere")
def test_nt1_building_the_windows_agent_needs_no_pipe_api() -> None:
    agent = agent_module.build_production_agent(platform="win32", dns_configurator=FakeDnsConfigurator())
    assert isinstance(module_of(agent, TrayBridge), TrayBridge)
    assert "win32pipe" not in sys.modules


async def test_nt1_the_wired_bridge_reports_the_meter_status() -> None:
    server = FakePipeServer()
    agent = build(server)
    bridge = module_of(agent, TrayBridge)
    bridge._presence._admit_hello = None
    bridge._presence._commit_hello = None
    await bridge.start()
    try:
        client = await connect(server)
        status = await expect_status(client)
        assert (status.phase, status.policy_version) == ("IDLE", 0)
        assert await client.next_message() == ipc.TodayReport(items=[])
    finally:
        await bridge.stop()


async def expect_status(client: FakePipeConnection) -> ipc.StatusUpdate:
    status = await client.next_message()
    if status == ipc.ClearLockScreen(generation=0):
        status = await client.next_message()
    assert isinstance(status, ipc.StatusUpdate)
    return status


@pytest.mark.parametrize(
    ("mode", "expected"), [("windows", ipc.LockNow), (None, ipc.ShowLockScreen)], ids=["windows", "default"]
)
async def test_f1_1_each_lock_mode_sends_its_own_message_only(
    tmp_path: Path, mode: str | None, expected: type[object]
) -> None:
    if mode == "windows":
        (tmp_path / "config.toml").write_text('lock_mode = "windows"\n', encoding="utf-8")
    server = FakePipeServer()
    agent = build(server)
    if mode == "windows":
        assert names(agent)[-2:] == ["tray_bridge", "tray_supervisor"]
        assert "lock_coordinator" not in names(agent)
    bridge = module_of(agent, TrayBridge)
    bridge._presence._admit_hello = None
    bridge._presence._commit_hello = None
    started = [m for m in agent.modules if isinstance(m, TrayBridge | LockCoordinator)]
    for module in started:
        await module.start()
    try:
        client = await connect(server)
        if mode is None:
            assert await client.next_message() == ipc.ClearLockScreen(generation=0)
        assert isinstance(await client.next_message(), ipc.StatusUpdate)
        assert await client.next_message() == ipc.TodayReport(items=[])
        await agent.bus.publish(LockRequested("quota_exhausted", "Parent"))
        assert isinstance(await client.next_message(), expected)
        # The warning is queued after the lock request, so an extra lock message would arrive first.
        await agent.bus.publish(QuotaWarning(1))
        assert await client.next_message() == ipc.Warn(minutes_left=1)
    finally:
        for module in reversed(started):
            await module.stop()


async def test_nt1_logoff_reaches_the_coordinator_before_the_bridge() -> None:
    server = FakePipeServer()
    agent = build(server)
    bridge, coordinator = module_of(agent, TrayBridge), module_of(agent, LockCoordinator)
    ended_sessions: list[int | None] = []

    async def record_session(_event: TrayLost) -> None:
        ended_sessions.append(coordinator._session_id)

    agent.bus.subscribe(TrayLost, record_session)
    bridge._presence._admit_hello = None
    bridge._presence._commit_hello = None
    await bridge.start()
    await coordinator.start()
    try:
        client = await connect(server)
        await client.next_message()
        await agent.bus.publish(SessionChanged("logoff", 1))
        await until(client.closed.is_set)
        assert ended_sessions == [None]
    finally:
        await coordinator.stop()
        await bridge.stop()


@pytest.mark.parametrize("mode", ["windows", "overlay"])
async def test_t101_supervises_both_modes_and_stops_before_the_bridge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    launcher = FakeTrayLauncher()
    clock = FakeClock()
    monkeypatch.setattr(tray_wiring, "_tray_launcher", lambda: launcher)
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    (tmp_path / "config.toml").write_text(f'lock_mode = "{mode}"\n', encoding="utf-8")
    server = FakePipeServer()
    agent = build(server)
    bridge = module_of(agent, TrayBridge)
    supervisor = module_of(agent, TraySupervisor)
    assert agent.modules.index(bridge) < agent.modules.index(supervisor)
    await bridge.start()
    await supervisor.start()
    try:
        await until(lambda: launcher.launched_sessions == [1])
        first = await connect(server, pid=launcher.last_pid, creation_time=launcher.last_creation_time)
        await first.next_message()
        clock.advance(10)
        first.client_close()
        await until(lambda: launcher.launched_sessions == [1, 1])
        second = await connect(server, pid=launcher.last_pid, creation_time=launcher.last_creation_time)
        await second.next_message()
        await agent.bus.publish(SessionChanged("logoff", 1))
        await until(second.closed.is_set)
        assert launcher.launched_sessions == [1, 1]
        await agent.bus.publish(SessionChanged("logon", 1))
        await until(lambda: launcher.launched_sessions == [1, 1, 1])
        third = await connect(server, pid=launcher.last_pid, creation_time=launcher.last_creation_time)
        await third.next_message()
    finally:
        await supervisor.stop()
        await bridge.stop()
    assert launcher.launched_sessions == [1, 1, 1]


@pytest.fixture
async def supervised_overlay(
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[tuple[agent_module.Agent, FakePipeServer, FakeTrayLauncher, FakeClock]]:
    launcher, clock, server = FakeTrayLauncher(), FakeClock(), FakePipeServer()
    monkeypatch.setattr(tray_wiring, "_tray_launcher", lambda: launcher)
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    agent = build(server)
    modules = [module_of(agent, kind) for kind in (TrayBridge, TraySupervisor, LockCoordinator)]
    for module in modules:
        await module.start()
    try:
        yield agent, server, launcher, clock
    finally:
        for module in reversed(modules):
            await module.stop()


async def connect_launched_tray(
    server: FakePipeServer, launcher: FakeTrayLauncher, generation: int
) -> FakePipeConnection:
    client = await connect(server, pid=launcher.last_pid, creation_time=launcher.last_creation_time)
    assert await client.next_message() == ipc.ClearLockScreen(generation=generation)
    assert isinstance(await client.next_message(), ipc.StatusUpdate)
    assert await client.next_message() == ipc.TodayReport(items=[])
    return client


@pytest.mark.parametrize("lock_still_holds", [True, False], ids=["still-locked", "lock-ended"])
async def test_nt1_lock_returns_in_a_new_tray_after_the_service_recovers(
    supervised_overlay: tuple[agent_module.Agent, FakePipeServer, FakeTrayLauncher, FakeClock],
    lock_still_holds: bool,
) -> None:
    agent, server, launcher, clock = supervised_overlay
    coordinator = module_of(agent, LockCoordinator)
    losses: list[TrayLost] = []

    async def record_loss(event: TrayLost) -> None:
        losses.append(event)

    agent.bus.subscribe(TrayLost, record_loss)
    await until(lambda: launcher.launched_sessions == [1])
    first_pid = launcher.last_pid
    first = await connect_launched_tray(server, launcher, generation=0)
    request = LockRequested("parent_lock", "Parent")
    await agent.bus.publish(request)
    shown = await first.next_message()
    assert isinstance(shown, ipc.ShowLockScreen)
    first.client_send_message(ipc.LockScreenShown(generation=shown.generation))
    await until(lambda: coordinator.state is LockState.SHOWN)

    clock.advance(10)
    first.client_close()
    await until(lambda: len(losses) == 1 and launcher.launched_sessions == [1, 1])
    assert losses == [TrayLost(1)]
    assert launcher.last_pid != first_pid
    replacement = await connect_launched_tray(server, launcher, generation=shown.generation)
    # A warning sent through the same pipe proves the tray received no replay of the old lock.
    await agent.bus.publish(QuotaWarning(1))
    assert await replacement.next_message() == ipc.Warn(minutes_left=1)
    if lock_still_holds:
        await agent.bus.publish(request)  # The meter repeats a lock request while the rule still applies.
        renewed = await replacement.next_message()
        assert isinstance(renewed, ipc.ShowLockScreen)
        assert renewed.generation > shown.generation
        assert renewed.decision == shown.decision


async def test_t101_expired_hello_never_opens_gate_when_replacement_is_pending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ogk_agent.service.gate import EnforcementGate

    launcher = FakeTrayLauncher()
    monkeypatch.setattr(tray_wiring, "_tray_launcher", lambda: launcher)
    server = FakePipeServer()
    clock = FakeClock()
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    agent = build(server)
    bridge = module_of(agent, TrayBridge)
    supervisor = module_of(agent, TraySupervisor)
    gate = EnforcementGate(FakeSessionInfo(active=1))
    gate.attach(agent.bus)
    await bridge.start()
    await supervisor.start()
    try:
        await until(lambda: supervisor._deadline is not None)
        clock.advance(10)
        supervisor._changed.set()
        await until(lambda: launcher.last_pid == 2)
        old = server.connect(1, peer_pid=1, peer_creation_time=1)
        old.client_send_message(ipc.Hello(session_id=1, tray_version="1"))
        await until(old.closed.is_set)
        assert not gate.is_open
        current = server.connect(1, peer_pid=2, peer_creation_time=2)
        current.client_send_message(ipc.Hello(session_id=1, tray_version="1"))
        await current.next_message()
        assert gate.is_open
    finally:
        await supervisor.stop()
        await bridge.stop()


async def test_t101_expired_deadline_after_admission_drops_link_without_publishing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If the Hello deadline expires after admit_hello returns True, adopt must not publish TrayConnected."""
    from ogk_agent.service.bus_messages import TrayConnected
    from ogk_agent.service.gate import EnforcementGate

    launcher = FakeTrayLauncher()
    clock = FakeClock()
    monkeypatch.setattr(tray_wiring, "_tray_launcher", lambda: launcher)
    monkeypatch.setattr(agent_module, "SystemClock", lambda: clock)
    server = FakePipeServer()
    agent = build(server)
    bridge, supervisor = module_of(agent, TrayBridge), module_of(agent, TraySupervisor)
    gate = EnforcementGate(FakeSessionInfo(active=1))
    gate.attach(agent.bus)
    connected: list[TrayConnected] = []
    agent.bus.subscribe(TrayConnected, lambda event: _append(connected, event))

    real_admit = supervisor.admit_hello

    async def admit_then_expire(session: int, pid: int, created: int) -> bool:
        allowed = await real_admit(session, pid, created)
        assert allowed
        clock.advance(10)
        supervisor._changed.set()
        await until(lambda: 1 in launcher.terminated_pids)
        return allowed

    bridge._presence._admit_hello = admit_then_expire
    await bridge.start()
    await supervisor.start()
    try:
        await until(lambda: supervisor._deadline is not None)
        client = await connect(server, pid=1, creation_time=1)
        await until(client.closed.is_set)
        assert not gate.is_open
        assert connected == []
    finally:
        await supervisor.stop()
        await bridge.stop()


async def _append(items: list[object], item: object) -> None:
    items.append(item)


@pytest.mark.parametrize("action", ["stop", "logoff"])
async def test_t101_hello_admission_does_not_block_bridge_lifecycle(action: str) -> None:
    from ogk_agent.service.supervisor import SupervisorConfig

    entered, release = asyncio.Event(), asyncio.Event()

    async def stalled_admission(*_identity: int) -> bool:
        entered.set()
        await release.wait()
        return True

    server = FakePipeServer()
    agent = build(server)
    bridge = module_of(agent, TrayBridge)
    bridge._presence._admit_hello = stalled_admission
    bridge._presence._commit_hello = None
    await bridge.start()
    client = server.connect(1, peer_pid=42, peer_creation_time=1)
    client.client_send_message(ipc.Hello(session_id=1, tray_version="1"))
    await until(entered.is_set)
    try:
        operation = bridge.stop() if action == "stop" else agent.bus.publish(SessionChanged("logoff", 1))
        await asyncio.wait_for(operation, SupervisorConfig().stop_timeout)
        release.set()
        await until(client.closed.is_set)
    finally:
        release.set()
        await bridge.stop()


async def test_t101_hello_publish_finishes_after_read_timeout() -> None:
    from ogk_agent.modules.tray_bridge import BridgeTimings
    from ogk_agent.service.bus_messages import TrayConnected

    async def allow(*_identity: int) -> bool:
        return True

    async def slow_subscriber(_event: TrayConnected) -> None:
        await asyncio.sleep(0.05)

    server = FakePipeServer()
    agent = build(server)
    bridge = module_of(agent, TrayBridge)
    bridge._presence._admit_hello = allow
    bridge._presence._commit_hello = None
    bridge._timings = BridgeTimings(hello_sec=0.02)
    agent.bus.subscribe(TrayConnected, slow_subscriber)
    await bridge.start()
    try:
        client = server.connect(1, peer_pid=42, peer_creation_time=1)
        client.client_send_message(ipc.Hello(session_id=1, tray_version="1"))
        await expect_status(client)
    finally:
        await bridge.stop()


async def test_t101_missing_peer_pid_is_refused_when_admission_is_required() -> None:
    server = FakePipeServer()
    bridge = module_of(build(server), TrayBridge)
    await bridge.start()
    try:
        client = await connect(server)
        await until(client.closed.is_set)
    finally:
        await bridge.stop()


async def test_t101_independently_started_tray_cannot_open_gate_and_is_replaced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A genuine tray not started by this supervisor must be terminated and replaced, never admitted."""
    from ogk_agent.platform.windows.tray_launcher import TokenIdentity, WtsTrayLauncher
    from ogk_agent.service.gate import EnforcementGate

    from apps.agent.tests.platform.test_t101_tray_launcher import EXE, Win32Fake

    class SessionOneWin32(Win32Fake):
        def __init__(self) -> None:
            super().__init__()
            self.identity = TokenIdentity(1, 0, 8192)
            self.processes = {12: (1, str(EXE), True)}
            self.creation_times = {12: 10, "process": 20, 42: 20}

        def active_console_session(self) -> int:
            return 1

        def create_process(self, *args: object) -> tuple[object, object, int]:
            process, thread, pid = super().create_process(*args)
            self.processes[pid] = (1, str(EXE), True)
            return process, thread, pid

    api = SessionOneWin32()
    launcher = WtsTrayLauncher(EXE, api=api, pin=api.pin)
    monkeypatch.setattr(tray_wiring, "_tray_launcher", lambda: launcher)
    server = FakePipeServer()
    agent = build(server)
    bridge = module_of(agent, TrayBridge)
    supervisor = module_of(agent, TraySupervisor)
    gate = EnforcementGate(FakeSessionInfo(active=1))
    gate.attach(agent.bus)
    await bridge.start()
    await supervisor.start()
    try:
        rogue = await connect(server, pid=12, creation_time=10)
        await until(rogue.closed.is_set)
        assert not gate.is_open
        assert ("terminate", 12) in api.events
        fresh = await connect(server, pid=42, creation_time=20)
        await expect_status(fresh)
        assert gate.is_open
    finally:
        await supervisor.stop()
        await bridge.stop()
