"""Build the modules that talk to the tray, in the order the NT1 gate and the lock need.

Owner: SV-Client · Task: T-015, T-090, T-098, T-115
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Literal

from ogk_agent.ipc.pipe_lock_presenter import PipeLockPresenter
from ogk_agent.ipc.pipe_server import PipeServer
from ogk_agent.ipc.tray_conversation import RulesSource
from ogk_agent.ipc.tray_status import StatusProvider, TodayProvider
from ogk_agent.modules.base import AgentContext, Module
from ogk_agent.modules.lock_coordinator import LockCoordinator
from ogk_agent.modules.tray_bridge import BridgeTimings, ChangesInputs, TrayBridge
from ogk_agent.modules.tray_launcher import UnavailableTrayLauncher
from ogk_agent.modules.tray_supervisor import TraySupervisor
from ogk_agent.platform.ports import TrayLauncher
from ogk_agent.platform.session_signals import SessionInfo
from ogk_agent.service.event_bus import EventBus
from ogk_agent.service.gate import EnforcementGate
from ogk_agent.service.paths import tray_exe_path

PipeServerFactory = Callable[[], PipeServer]


def windows_pipe_server() -> PipeServer:
    """The production pipe. Imported here so other systems never load the Windows adapter."""
    from ogk_agent.platform.windows.pipe import WindowsPipeServer

    return WindowsPipeServer(image_path=tray_exe_path())


def build_tray_modules(
    bus: EventBus,
    ctx: AgentContext,
    gate: EnforcementGate,
    *,
    sessions: SessionInfo,
    status: StatusProvider,
    today: TodayProvider,
    changes: ChangesInputs | None = None,
    rules: RulesSource | None = None,
    lock_mode: Literal["windows", "overlay"],
    server: PipeServer,
    child_at_console: Callable[[], str | None] | None = None,
) -> list[Module]:
    """Build the tray supervisor before the bridge, then start it after the pipe opens.

    `changes` (log and policy probe) lets the bridge answer the changes query; without it, no reply.
    `rules` finds the policy for the rules query in the same way.

    Owner: SV-Client · Task: T-101, T-098
    """
    supervisor = TraySupervisor(bus, ctx, launcher=_tray_launcher(), sessions=sessions)
    presenter = PipeLockPresenter()
    coordinator = (
        _overlay_coordinator(bus, ctx, gate, sessions, supervisor, presenter) if lock_mode == "overlay" else None
    )
    bridge = TrayBridge(
        bus,
        ctx,
        server=server,
        sessions=sessions,
        status=status,
        today=today,
        changes=changes,
        rules=rules,
        send_lock_now=lock_mode == "windows",
        timings=BridgeTimings(hello_sec=10),
        admit_hello=supervisor.admit_hello,
        commit_hello=supervisor.commit_hello,
        child_at_console=child_at_console,
    )
    if coordinator is None:
        return [bridge, supervisor]
    presenter.bind(bridge.send)
    return [bridge, supervisor, coordinator]


def _overlay_coordinator(
    bus: EventBus,
    ctx: AgentContext,
    gate: EnforcementGate,
    sessions: SessionInfo,
    supervisor: TraySupervisor,
    presenter: PipeLockPresenter,
) -> LockCoordinator:
    """The coordinator that shows the lock itself (overlay mode); the tray only draws what it is told."""
    return LockCoordinator(
        bus, ctx, presenter=presenter, request_tray=supervisor.request_recovery, gate=gate, session_info=sessions
    )


def _tray_launcher() -> TrayLauncher:
    """Choose the platform's tray launcher.

    Owner: SV-Client · Task: T-101
    """
    if sys.platform == "win32" and (exe := tray_exe_path()) is not None:
        from ogk_agent.platform.windows.tray_launcher import WtsTrayLauncher

        return WtsTrayLauncher(exe)
    return UnavailableTrayLauncher()
