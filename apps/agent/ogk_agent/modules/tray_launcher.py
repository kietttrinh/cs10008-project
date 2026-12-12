"""Starting the tray in the child's session: not possible yet.

The real launcher needs the installed tray program, which the installer task delivers.
Until then this placeholder says so, and the `LockCoordinator` follows its give-up rule
(NT1: when the tray cannot be shown, enforcement stops; there is no hidden fallback).

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

from ogk_agent.platform.ports import TrayLauncher


class UnavailableTrayLauncher(TrayLauncher):
    """A `TrayLauncher` that always reports "cannot launch".

    Owner: SV-Client · Task: T-015
    """

    async def launch_in_session(self, session_id: int) -> bool:
        return False
