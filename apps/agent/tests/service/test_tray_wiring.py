"""How the production agent wires the pipe, the bridge and the lock screen (T-015).

Owner: SV-Client · Task: T-090
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from ogk_agent.modules.lock_coordinator import LockCoordinator
from ogk_agent.modules.tray_bridge import TrayBridge
from ogk_agent.platform.fake.dns_config import FakeDnsConfigurator
from ogk_agent.platform.fake.pipe import FakePipeConnection, FakePipeServer
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.service import agent as agent_module
from ogk_agent.service.bus_messages import LockRequested, SessionChanged
from ogk_core.protocol import ipc
from structlog.testing import capture_logs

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


async def connect(server: FakePipeServer) -> FakePipeConnection:
    client = server.connect(1)
    client.client_send_message(ipc.Hello(session_id=1, tray_version="1"))
    return client


def test_nt1_the_windows_agent_serves_the_pipe_and_leaves_the_coordinator_out() -> None:
    agent = build(FakePipeServer())
    assert names(agent)[-1] == "tray_bridge"
    assert "lock_coordinator" not in names(agent)


def test_f1_1_overlay_mode_wires_the_coordinator_after_the_bridge(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text('lock_mode = "overlay"\n', encoding="utf-8")
    # Modules stop in reverse order: the coordinator clears the screen while the pipe still works.
    assert names(build(FakePipeServer()))[-2:] == ["tray_bridge", "lock_coordinator"]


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
    await bridge.start()
    try:
        client = await connect(server)
        status = await client.next_message()
        assert isinstance(status, ipc.StatusUpdate)
        assert (status.phase, status.policy_version) == ("IDLE", 0)
        assert await client.next_message() == ipc.TodayReport(items=[])
    finally:
        await bridge.stop()


@pytest.mark.parametrize(
    ("mode", "expected"), [("windows", ipc.LockNow), ("overlay", ipc.ShowLockScreen)], ids=["windows", "overlay"]
)
async def test_f1_1_each_lock_mode_sends_its_own_message_only(
    tmp_path: Path, mode: str, expected: type[object]
) -> None:
    (tmp_path / "config.toml").write_text(f'lock_mode = "{mode}"\n', encoding="utf-8")
    server = FakePipeServer()
    agent = build(server)
    started = [m for m in agent.modules if isinstance(m, TrayBridge | LockCoordinator)]
    for module in started:
        await module.start()
    try:
        client = await connect(server)
        if mode == "overlay":
            assert await client.next_message() == ipc.ClearLockScreen(generation=0)
        assert isinstance(await client.next_message(), ipc.StatusUpdate)
        assert await client.next_message() == ipc.TodayReport(items=[])
        await agent.bus.publish(LockRequested("quota_exhausted", "Parent"))
        assert isinstance(await client.next_message(), expected)
        assert client.delivered.empty()
    finally:
        for module in reversed(started):
            await module.stop()


async def test_nt1_logoff_reaches_the_coordinator_before_the_bridge(tmp_path: Path) -> None:
    (tmp_path / "config.toml").write_text('lock_mode = "overlay"\n', encoding="utf-8")
    server = FakePipeServer()
    agent = build(server)
    bridge, coordinator = module_of(agent, TrayBridge), module_of(agent, LockCoordinator)
    await bridge.start()
    await coordinator.start()
    try:
        client = await connect(server)
        await client.next_message()
        with capture_logs() as logs:
            await agent.bus.publish(SessionChanged("logoff", 1))
            await until(client.closed.is_set)
        # A relaunch attempt would log a refusal: the coordinator had already forgotten the session.
        assert "lock_tray_relaunch_refused" not in [entry["event"] for entry in logs]
    finally:
        await coordinator.stop()
        await bridge.stop()
