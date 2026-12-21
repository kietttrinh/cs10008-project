"""Launcher used on platforms without Windows session APIs.

Owner: SV-Client · Task: T-101
"""

from threading import Event

from ogk_agent.platform.ports import LaunchResult, TrayLauncher


class UnavailableTrayLauncher(TrayLauncher):
    """Report a fixed launch fault where tray launching is unsupported.

    Owner: SV-Client · Task: T-101
    """

    async def launch_in_session(self, session_id: int, *, cancelled: Event | None = None) -> LaunchResult:
        return LaunchResult("fault", "unsupported_platform")

    async def is_running(self, pid: int) -> bool:
        return False

    async def terminate(self, pid: int) -> None:
        return None
