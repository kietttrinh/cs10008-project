"""Build the modules that talk to the tray, in the order the NT1 gate and the lock need.

Owner: SV-Client · Task: T-015, T-090
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Literal

from ogk_agent.ipc.pipe_lock_presenter import PipeLockPresenter
from ogk_agent.ipc.pipe_server import PipeServer
from ogk_agent.ipc.tray_status import StatusProvider, TodayProvider
from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.modules.lock_coordinator import LockCoordinator
from ogk_agent.modules.tray_bridge import TrayBridge
from ogk_agent.modules.tray_launcher import UnavailableTrayLauncher
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate

PipeServerFactory = Callable[[], PipeServer]


def windows_pipe_server() -> PipeServer:
    """The production pipe. Imported here so other systems never load the Windows adapter."""
    from ogk_agent.platform.windows.pipe import WindowsPipeServer

    return WindowsPipeServer()


def build_tray_modules(
    bus: EventBus,
    ctx: AgentContext,
    gate: EnforcementGate,
    *,
    sessions: SessionInfo,
    status: StatusProvider,
    today: TodayProvider,
    lock_mode: Literal["windows", "overlay"],
    server: PipeServer,
) -> list[Module]:
    """The bridge, plus the lock coordinator in overlay mode.

    Two orders matter here. The coordinator is BUILT first so it hears of a logoff before the
    bridge publishes `TrayLost` (otherwise it would try to relaunch the tray in a session
    that has ended). It is listed LAST so it stops first (modules stop in reverse order) and
    can still clear the lock screen over the pipe.
    """
    presenter = PipeLockPresenter()
    coordinator: LockCoordinator | None = None
    if lock_mode == "overlay":
        coordinator = LockCoordinator(
            bus,
            ctx,
            presenter=presenter,
            launcher=UnavailableTrayLauncher(),
            gate=gate,
            session_info=sessions,
        )
    bridge = TrayBridge(
        bus, ctx, server=server, sessions=sessions, status=status, today=today, send_lock_now=lock_mode == "windows"
    )
    if coordinator is None:
        return [bridge]
    presenter.bind(bridge.send)
    return [bridge, coordinator]
