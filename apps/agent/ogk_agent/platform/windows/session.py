"""WTS session queries used by the gate, process monitor, T-101 tray launcher and profile resolver.

Owner: SV-Client · Task: T-101
"""

from __future__ import annotations

from typing import Any

from ogk_agent.platform.session_signals import SessionInfo, normalise_session_id

__all__ = ["SessionInfo", "WtsSessionInfo"]


def _is_windows_error(error: Exception) -> bool:
    """`pywintypes.error` is not an OSError, so it is recognised by its `winerror`.

    Owner: SV-Client · Task: T-084
    """
    return isinstance(error, OSError) or hasattr(error, "winerror")


class WtsSessionInfo:
    """Ask Windows which session owns the physical console or a process.

    Owner: SV-Client · Task: T-101
    """

    def __init__(self, *, wts: Any = None, security: Any = None) -> None:
        self._wts = wts
        self._security = security

    def _api(self) -> Any:
        if self._wts is not None:
            return self._wts
        import win32ts

        return win32ts

    def _security_api(self) -> Any:
        if self._security is not None:
            return self._security
        import win32security

        return win32security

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
            if not _is_windows_error(error):
                raise
        return None

    def active_console_sid(self) -> str | None:
        """Read the console user's SID from their token; only LocalSystem may ask for it.

        `WTSQuerySessionInformation` has no SID class, hence the token. The console is read
        again afterwards: an account switch during the lookup must not name the old user.

        Owner: SV-Client · Task: T-084
        """
        session = self.active_console_session()
        if not session:  # None, or session 0: services only, never a person
            return None
        try:
            sid = self._token_sid(session)
        except Exception as error:
            if not _is_windows_error(error):
                raise
            return None
        return sid if self.active_console_session() == session else None

    def _token_sid(self, session: int) -> str | None:
        """Close the token on every path: a leaked handle per retry would pile up all day.

        Owner: SV-Client · Task: T-084
        """
        token = self._api().WTSQueryUserToken(session)
        try:
            security = self._security_api()
            sid, _attributes = security.GetTokenInformation(token, security.TokenUser)
            text = None if sid is None else security.ConvertSidToStringSid(sid)
            return text if isinstance(text, str) and text else None
        finally:
            token.Close()

    def user_session_count(self) -> int:
        """Disconnected sessions count too: that is what fast user switching leaves behind.

        Owner: SV-Client · Task: T-084
        """
        wts = self._api()
        try:
            sessions = wts.WTSEnumerateSessions(wts.WTS_CURRENT_SERVER_HANDLE)
        except Exception as error:
            if not _is_windows_error(error):
                raise
            return 0
        return sum(self._has_user(entry["SessionId"]) for entry in sessions)

    def _has_user(self, session: int) -> bool:
        """Session 0 holds services only. The name is tested for emptiness and dropped.

        Owner: SV-Client · Task: T-084
        """
        if session == 0:
            return False
        wts = self._api()
        try:
            return bool(wts.WTSQuerySessionInformation(wts.WTS_CURRENT_SERVER_HANDLE, session, wts.WTSUserName))
        except Exception as error:
            if not _is_windows_error(error):
                raise
            return False

    def session_of_pid(self, pid: int) -> int | None:
        try:
            return normalise_session_id(self._api().ProcessIdToSessionId(pid))
        except Exception as error:
            if _is_windows_error(error):
                return None
            raise
