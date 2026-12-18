"""The lock overlay over the pipe: presenter, acknowledgement and coordinator together.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from ogk_agent.ipc.pipe_lock_presenter import PipeLockPresenter, TrayNotConnected
from ogk_agent.modules.base import AgentContext
from ogk_agent.modules.lock_coordinator import LockCoordinator, LockState
from ogk_agent.modules.tray_bridge import BridgeTimings, TrayBridge
from ogk_agent.modules.tray_launcher import UnavailableTrayLauncher
from ogk_agent.modules.tray_supervisor import TraySupervisor
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.lock_screen import FakeTrayLauncher
from ogk_agent.platform.fake.pipe import FakePipeConnection, FakePipeServer
from ogk_agent.platform.fake.session import FakeSessionInfo
from ogk_agent.platform.ports import LockScreenRequest
from ogk_agent.service.bus_messages import (
    LockRequested,
    LockShown,
    SessionChanged,
    TrayConnected,
    TrayLost,
    UnlockGranted,
)
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_core.domain.clock import TrustedTime
from ogk_core.protocol import ipc

from apps.agent.tests.modules.test_tray_bridge import CHILD, OTHER, closed, until

REQUEST = LockScreenRequest(1, "quota_exhausted", "Parent")


async def test_nt4_show_sends_the_reason_and_the_rule_owner() -> None:
    sent: list[ipc.ServiceToTray] = []
    presenter = PipeLockPresenter()
    presenter.bind(lambda message: sent.append(message) is None)
    await presenter.show(REQUEST)
    await presenter.clear(1)
    view = ipc.DecisionView(kind="quota", subject="", reason_code="quota_exhausted", category="", set_by="Parent")
    assert sent == [ipc.ShowLockScreen(generation=1, decision=view), ipc.ClearLockScreen(generation=1)]


@pytest.mark.parametrize("bound", [False, True], ids=["never_bound", "no_tray"])
async def test_nt1_show_fails_and_clear_is_silent_without_a_tray(bound: bool) -> None:
    presenter = PipeLockPresenter()
    if bound:
        presenter.bind(lambda _message: False)
    with pytest.raises(TrayNotConnected):
        await presenter.show(REQUEST)
    await presenter.clear(0)  # the coordinator sends a clear again when a tray connects


async def test_nt1_the_placeholder_launcher_says_it_cannot_launch() -> None:
    assert (await UnavailableTrayLauncher().launch_in_session(CHILD)).status == "fault"


class Overlay:
    """Gate, coordinator, presenter and bridge wired in the production order."""

    def __init__(self, tmp_path: Path) -> None:
        self.bus = EventBus()
        self.sessions = FakeSessionInfo(active=CHILD)
        gate = EnforcementGate(session_info=self.sessions)
        gate.attach(self.bus)
        self.clock = FakeClock()
        ctx = AgentContext(self.clock, TrustedTime(self.clock), tmp_path)
        presenter = PipeLockPresenter()
        self.launcher = FakeTrayLauncher()
        self.supervisor = TraySupervisor(self.bus, ctx, launcher=self.launcher, sessions=self.sessions)
        self.coordinator = LockCoordinator(
            self.bus,
            ctx,
            presenter=presenter,
            request_tray=self.supervisor.request_recovery,
            gate=gate,
            session_info=self.sessions,
            tick_interval_sec=3600.0,
        )
        self.server = FakePipeServer()
        self.bridge = TrayBridge(
            self.bus,
            ctx,
            server=self.server,
            sessions=self.sessions,
            status=lambda: {},
            today=lambda: [],
            send_lock_now=False,
            timings=BridgeTimings(hello_sec=60.0, tick_sec=3600.0),
        )
        presenter.bind(self.bridge.send)
        self.acks: list[LockShown] = []
        self.connected: list[object] = []
        self.bus.subscribe(LockShown, self._record_ack)
        self.bus.subscribe(TrayConnected, self._record_tray)
        self.bus.subscribe(TrayLost, self._record_tray)

    async def _record_ack(self, event: LockShown) -> None:
        self.acks.append(event)

    async def _record_tray(self, event: object) -> None:
        self.connected.append(event)

    async def tray(self, session_id: int = CHILD) -> FakePipeConnection:
        client = self.server.connect(session_id)
        client.client_send_message(ipc.Hello(session_id=session_id, tray_version="1"))
        return client


@pytest.fixture
async def overlay(tmp_path: Path) -> AsyncIterator[Overlay]:
    wired = Overlay(tmp_path)
    await wired.bridge.start()
    await wired.supervisor.start()
    await until(lambda: wired.launcher.launched_sessions == [CHILD])
    await wired.coordinator.start()
    yield wired
    await wired.coordinator.stop()
    await wired.supervisor.stop()
    await wired.bridge.stop()


async def test_f1_1_lock_is_shown_acknowledged_and_cleared_over_the_pipe(overlay: Overlay) -> None:
    client = await overlay.tray()
    assert await client.next_message() == ipc.ClearLockScreen(generation=0)  # leftovers are dismissed
    assert await client.next_message() == ipc.TodayReport(items=[])
    await overlay.bus.publish(LockRequested("quota_exhausted", "Parent"))
    shown = await client.next_message()
    assert isinstance(shown, ipc.ShowLockScreen)
    client.client_send_message(ipc.LockScreenShown(generation=shown.generation))
    await until(lambda: overlay.coordinator.state is LockState.SHOWN)
    assert overlay.acks == [LockShown(shown.generation, CHILD)]
    await overlay.bus.publish(UnlockGranted("cmd-1"))
    assert await client.next_message() == ipc.ClearLockScreen(generation=shown.generation)
    assert overlay.coordinator.state is LockState.UNLOCKED


async def test_nt1_lock_ack_from_another_session_is_ignored(overlay: Overlay) -> None:
    client = await overlay.tray()
    await client.next_message()
    await overlay.bus.publish(LockRequested("quota_exhausted", "Parent"))
    foreign = await overlay.tray(OTHER)
    foreign.client_send_message(ipc.LockScreenShown(generation=1))
    await closed(foreign)
    assert overlay.acks == []
    assert overlay.coordinator.state is LockState.LOCK_PENDING
    await overlay.bus.publish(LockShown(1, OTHER))  # even a forged bus event does not count
    assert overlay.coordinator.state is LockState.LOCK_PENDING


async def test_nt1_logoff_does_not_relaunch_the_tray_in_the_ended_session(overlay: Overlay) -> None:
    client = await overlay.tray()
    await client.next_message()
    await overlay.bus.publish(SessionChanged("logoff", CHILD))
    assert overlay.connected == [TrayConnected(CHILD), TrayLost()]
    assert overlay.launcher.launched_sessions == [CHILD]  # only the initial launch


async def test_nt1_a_lost_tray_is_relaunched_and_the_lock_returns(overlay: Overlay) -> None:
    client = await overlay.tray()
    assert await client.next_message() == ipc.ClearLockScreen(generation=0)
    assert await client.next_message() == ipc.TodayReport(items=[])
    await overlay.bus.publish(LockRequested("parent_lock", "Parent"))
    assert isinstance(await client.next_message(), ipc.ShowLockScreen)
    overlay.clock.advance(10)
    client.client_close()
    await until(lambda: overlay.launcher.launched_sessions == [CHILD, CHILD])
    replacement = await overlay.tray()
    assert await replacement.next_message() == ipc.ClearLockScreen(generation=1)  # nothing is replayed
    assert await replacement.next_message() == ipc.TodayReport(items=[])
    await overlay.bus.publish(LockRequested("parent_lock", "Parent"))  # the meter asks again
    shown = await replacement.next_message()
    assert isinstance(shown, ipc.ShowLockScreen)
    assert (shown.generation, shown.decision.reason_code) == (2, "parent_lock")
