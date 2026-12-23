"""LiveTrayController: pure-Python coordinator between NamedPipeBridge and DesktopMonitor (T-022).

Owner: SV-UI · Task: T-022
"""

from __future__ import annotations

from typing import Literal, Protocol, cast

import structlog
from ogk_core.protocol import ipc
from pydantic import ValidationError

from tray.desktop import DesktopMonitor, normalize_exe_name

_VALID_VIEWS = frozenset({"today", "rules", "changes"})
_VALID_REQUESTS = frozenset({"more_time", "wrong_block"})

log = structlog.get_logger(__name__)


class TrayBridgePort(Protocol):
    """Minimal send/stop interface satisfied by NamedPipeBridge. Owner: SV-UI · Task: T-022"""

    def send(self, msg: ipc.TrayToService) -> None: ...
    def stop(self) -> None: ...


class LiveTrayController:
    """Sends 1 s activity heartbeats and forwards UI queries/requests safely. Owner: SV-UI · Task: T-022"""

    def __init__(self, bridge: TrayBridgePort, desktop: DesktopMonitor) -> None:
        self._bridge = bridge
        self._desktop = desktop

    def _safe_send(self, msg: ipc.TrayToService) -> bool:
        try:
            self._bridge.send(msg)
            return True
        except (ConnectionError, OSError, ValueError) as exc:
            log.warning("live_tray.send_failed", msg_type=msg.type, error_type=type(exc).__name__)
            return False

    def report_once(self) -> None:
        """Sample idle seconds + foreground .exe and send them to the service."""
        idle_sec = self._desktop.idle_seconds()
        if idle_sec is not None:
            self._safe_send(ipc.InputActivity(idle_sec=max(0, idle_sec)))
        exe = normalize_exe_name(self._desktop.foreground_exe())
        if exe is not None:
            try:
                fg_msg = ipc.ForegroundApp(exe=exe)
            except ValidationError:
                return
            self._safe_send(fg_msg)

    def on_view(self, view: str) -> None:
        """Forward a tray view navigation click as QueryView."""
        if view not in _VALID_VIEWS:
            return
        self._safe_send(ipc.QueryView(view=cast(Literal["today", "rules", "changes"], view)))

    def on_request_submitted(self, req: object) -> bool:
        """Forward a validated ChildRequest emitted by RequestDialog; return False on send failure."""
        if isinstance(req, ipc.ChildRequest):
            return self._safe_send(req)
        return False

    def on_lock_shown(self, generation: int) -> None:
        """Confirm that the lock screen of `generation` is visible (T-079 / T-080)."""
        if generation >= 1:
            self._safe_send(ipc.LockScreenShown(generation=generation))

    def on_request(self, kind: str, subject: str = "") -> None:
        """Forward a child request click as ChildRequest."""
        if kind not in _VALID_REQUESTS:
            return
        try:
            req = ipc.ChildRequest(kind=cast(Literal["more_time", "wrong_block"], kind), subject=subject)
        except ValidationError:
            return
        self._safe_send(req)
