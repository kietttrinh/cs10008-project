"""WTS: which session is at the console, and which session a process runs in.

Only the two pywin32 calls live here; the "no session" conversion is the pure
`normalise_session_id` (tested on any OS). The fake is `platform/fake/session.py`.
Launching the tray with CreateProcessAsUser is a later task (T-022 / T-023).

Owner: SV-Client - Task: T-021
"""

from __future__ import annotations

import pywintypes
import win32ts

from ogk_agent.platform.session_signals import SessionInfo, normalise_session_id

__all__ = ["SessionInfo", "WtsSessionInfo"]


class WtsSessionInfo:
    """`SessionInfo` port backed by the Windows Terminal Services API.

    Owner: SV-Client - Task: T-021
    """

    def active_console_session(self) -> int | None:
        return normalise_session_id(win32ts.WTSGetActiveConsoleSessionId())

    def session_of_pid(self, pid: int) -> int | None:
        try:
            return normalise_session_id(win32ts.ProcessIdToSessionId(pid))
        except pywintypes.error:  # no such process, or access denied
            return None
