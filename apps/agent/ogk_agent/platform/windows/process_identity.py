"""Who owns a process: its Windows session and its user name.

AppGuard may only end the CHILD's processes (the console session, a normal user account),
so every `ProcessStart` carries these two facts. They are read here, in one place, so the
two real monitors (WMI and polling) answer the same way.

The session id comes from `WtsSessionInfo.session_of_pid` (pywin32, Windows only). pywin32
is imported lazily so this module also loads on macOS and Linux, where the answer is simply
"unknown" (None) and AppGuard keeps the process.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

import sys
from collections.abc import Callable

SessionLookup = Callable[[int], int | None]
"""Maps a PID to its session id, or None when it cannot be read."""

_wts: object | None = None


def default_session_lookup(pid: int) -> int | None:
    """Ask Windows for the session of `pid`; None off Windows or if the process is gone."""
    global _wts
    if sys.platform != "win32":
        return None
    if _wts is None:
        from ogk_agent.platform.windows.session import WtsSessionInfo

        _wts = WtsSessionInfo()
    return _wts.session_of_pid(pid)  # type: ignore[attr-defined]


def owner_name(raw: object) -> str | None:
    """Keep a usable user name, or None.

    psutil answers None when Windows refuses to show the owner (a protected process). A
    value that is not a non-empty string is treated the same way: unknown, never guessed.
    """
    return raw if isinstance(raw, str) and raw.strip() else None
