"""WTS session queries used by the gate, process monitor and T-101 tray launcher.

Owner: SV-Client · Task: T-101
"""

from __future__ import annotations

from typing import Any

from ogk_agent.platform.session_signals import SessionInfo, normalise_session_id

__all__ = ["SessionInfo", "WtsSessionInfo"]


class WtsSessionInfo:
    """Ask Windows which session owns the physical console or a process.

    Owner: SV-Client · Task: T-101
    """

    def __init__(self, *, wts: Any = None) -> None:
        self._wts = wts

    def _api(self) -> Any:
        if self._wts is not None:
            return self._wts
        import win32ts

        return win32ts

    def active_console_session(self) -> int | None:
        return normalise_session_id(self._api().WTSGetActiveConsoleSessionId())

    def logged_on_console_session(self) -> int | None:
        """An attached Winlogon session becomes eligible only when it has a user.

        Owner: SV-Client · Task: T-101
        """
        session = self.active_console_session()
        if session is None:
            return None
        wts = self._api()
        try:
            server = wts.WTS_CURRENT_SERVER_HANDLE
            if wts.WTSQuerySessionInformation(server, session, wts.WTSConnectState) != wts.WTSActive:
                return None
            # The name answers only whether logon finished. It is never stored or logged.
            if wts.WTSQuerySessionInformation(server, session, wts.WTSUserName):
                return session
        except Exception as error:
            if not isinstance(error, OSError) and not hasattr(error, "winerror"):
                raise
        return None

    def session_of_pid(self, pid: int) -> int | None:
        try:
            return normalise_session_id(self._api().ProcessIdToSessionId(pid))
        except Exception as error:
            if isinstance(error, OSError) or hasattr(error, "winerror"):
                return None
            raise
