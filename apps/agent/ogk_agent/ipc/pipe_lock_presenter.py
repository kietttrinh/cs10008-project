"""`LockPresenter` over the pipe: ask the tray to show or dismiss the lock screen.

The presenter only sends. The tray's acknowledgement arrives as `LockScreenShown`, which the
bridge turns into the bus event `LockShown`; the `LockCoordinator` listens for that.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

from collections.abc import Callable

from ogk_core.protocol import ipc

from ogk_agent.ipc.tray_messages import lock_decision
from ogk_agent.platform.ports import LockPresenter, LockScreenRequest


class TrayNotConnected(Exception):
    """There is no tray to show the lock to (the message is a fixed code)."""

    def __init__(self) -> None:
        super().__init__("pipe_no_tray")


def _no_channel(_message: ipc.ServiceToTray) -> bool:
    return False


class PipeLockPresenter(LockPresenter):
    """Send lock screen messages through whatever `bind` connected.

    Why `bind` instead of a constructor argument: the coordinator needs the presenter when
    it is built, and it must be built before the bridge so that it hears of a logoff first.

    Owner: SV-Client · Task: T-015
    """

    def __init__(self) -> None:
        self._send: Callable[[ipc.ServiceToTray], bool] = _no_channel

    def bind(self, send: Callable[[ipc.ServiceToTray], bool]) -> None:
        self._send = send

    async def show(self, request: LockScreenRequest) -> None:
        """Raise when nothing could be sent, so the coordinator tries again."""
        decision = lock_decision(request.reason_code, request.set_by)
        if not self._send(ipc.ShowLockScreen(generation=request.generation, decision=decision)):
            raise TrayNotConnected

    async def clear(self, generation: int) -> None:
        """Without a tray there is nothing to dismiss: the next connection is sent a clear."""
        self._send(ipc.ClearLockScreen(generation=generation))
