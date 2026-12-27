"""Pure logic for Windows session and power signals: numbers in, bus events out.

Why this file has no pywin32 import: the service receives raw numbers from the SCM
(`WTS_SESSION_LOCK` = 7 ...). Turning those numbers into the `SessionChanged` /
`PowerEvent` of the EventBus is plain Python, so it lives here and is tested on any OS.
The Windows files (`platform/windows/service_framework.py`, `platform/windows/session.py`)
only hand numbers to these functions.

Rule for the whole file: never raise on odd input. These functions are called on the
service control-handler thread, where an exception would be reported to Windows as a
failed control.

Owner: SV-Client - Task: T-021
"""

from __future__ import annotations

from typing import Literal, Protocol

from ogk_agent.service.bus_messages import PowerEvent, SessionChanged

# ---- WTS_SESSION_* : the `event_type` of SERVICE_CONTROL_SESSIONCHANGE (wtsapi32.h)
WTS_CONSOLE_CONNECT = 0x1
WTS_CONSOLE_DISCONNECT = 0x2
WTS_REMOTE_CONNECT = 0x3
WTS_REMOTE_DISCONNECT = 0x4
WTS_SESSION_LOGON = 0x5
WTS_SESSION_LOGOFF = 0x6
WTS_SESSION_LOCK = 0x7
WTS_SESSION_UNLOCK = 0x8

# ---- PBT_* : the `event_type` of SERVICE_CONTROL_POWEREVENT (winuser.h)
PBT_APMSUSPEND = 0x4
PBT_APMRESUMESUSPEND = 0x7
PBT_APMRESUMEAUTOMATIC = 0x12

# ---- the `control` codes of the SCM handler (winsvc.h). A Windows-only test checks that
# these equal pywin32's `win32service.SERVICE_CONTROL_*`.
SERVICE_CONTROL_POWEREVENT = 0xD
SERVICE_CONTROL_SESSIONCHANGE = 0xE

# `WTSGetActiveConsoleSessionId()` returns this when no session is attached to the console.
NO_SESSION_ID = 0xFFFFFFFF

# Remote (RDP) connects are deliberately absent: the child sits at the physical console.
_SESSION_KINDS: dict[int, Literal["lock", "unlock", "logon", "logoff", "console_connect", "console_disconnect"]] = {
    WTS_CONSOLE_CONNECT: "console_connect",
    WTS_CONSOLE_DISCONNECT: "console_disconnect",
    WTS_SESSION_LOGON: "logon",
    WTS_SESSION_LOGOFF: "logoff",
    WTS_SESSION_LOCK: "lock",
    WTS_SESSION_UNLOCK: "unlock",
}


def map_session_change(event_type: int, session_id: int) -> SessionChanged | None:
    """Turn a WTS session code into a `SessionChanged`, or None when we do not care."""
    kind = _SESSION_KINDS.get(event_type)
    if kind is None or session_id < 0:
        return None
    return SessionChanged(kind=kind, session_id=session_id)


def map_power_event(event_type: int) -> PowerEvent | None:
    """Turn a PBT power code into a `PowerEvent`, or None when we do not care.

    Windows sends `PBT_APMRESUMEAUTOMATIC` (0x12) on EVERY wake-up and, when a person
    caused it, also `PBT_APMRESUMESUSPEND` (0x7). Both mean "the PC is awake", so this
    mapper returns a resume for 0x12 only: the bridge never needs to remove duplicates
    because 0x7 simply maps to None.
    """
    if event_type == PBT_APMSUSPEND:
        return PowerEvent(kind="suspend")
    if event_type == PBT_APMRESUMEAUTOMATIC:
        return PowerEvent(kind="resume")
    return None


def event_from_control(control: int, event_type: int, data: object) -> SessionChanged | PowerEvent | None:
    """Everything `SvcOtherEx` needs, as one pure function: SCM arguments in, bus event out.

    Returns None for every control we do not handle, for events we ignore and for a
    session change whose data has no readable session id. For POWEREVENT only
    `event_type` matters (pywin32 gives `data=None` except for power-setting changes).
    """
    if control == SERVICE_CONTROL_SESSIONCHANGE:
        session_id = session_id_from_control_data(data)
        return None if session_id is None else map_session_change(event_type, session_id)
    if control == SERVICE_CONTROL_POWEREVENT:
        return map_power_event(event_type)
    return None


def session_id_from_control_data(data: object) -> int | None:
    """Read the session id out of the `data` argument of `SvcOtherEx` (SESSIONCHANGE).

    pywin32 builds it as the one-item tuple `(dwSessionId,)` (PythonService.cpp,
    `Py_BuildValue("(i)", ...)`; its demo serviceEvents.py says "a single elt tuple, but
    this could potentially grow"), so the id is the FIRST item. Anything else gives None.
    """
    if not isinstance(data, tuple) or not data:
        return None
    first = data[0]
    if isinstance(first, bool) or not isinstance(first, int) or first < 0:
        return None
    return first


def normalise_session_id(raw: int) -> int | None:
    """Turn the "no session" marker (0xFFFFFFFF, or -1 if read as signed) into None."""
    return None if raw < 0 or raw == NO_SESSION_ID else raw


class SessionInfo(Protocol):
    """Port: which Windows session is where. Real: `WtsSessionInfo`; fake: `FakeSessionInfo`.

    Owner: SV-Client - Task: T-021
    """

    def active_console_session(self) -> int | None:
        """Id of the session at the physical console, or None when nobody is there."""
        ...

    def logged_on_console_session(self) -> int | None:
        """Return the active console session only once a user is logged on."""
        ...

    def session_of_pid(self, pid: int) -> int | None:
        """Session id a process runs in, or None when the process is gone."""
        ...

    def active_console_sid(self) -> str | None:
        """SID of the account at the console, or None when it could not be determined.

        None is never "nobody is a child": no console session, a failed lookup and a session
        in transition all answer None. The SID stays on this PC and is never logged.

        Owner: SV-Client · Task: T-084
        """
        ...

    def user_session_count(self) -> int:
        """How many sessions have a logged-on user (0 when unknown), to notice a second one.

        Owner: SV-Client · Task: T-084
        """
        ...


class ActiveSessionFilter:
    """Lets a `SessionChanged` through only when it concerns the active console session.

    Why: with two accounts logged in, the other account's lock and unlock must not start
    or stop the child's counter. A departure can arrive after Windows has already
    moved the console, so keep the previous session until a departure or a matching
    event for the new session reaches us.

    Owner: SV-Client - Task: T-021
    """

    def __init__(self, session_info: SessionInfo) -> None:
        self._session_info = session_info
        self._last_active = session_info.active_console_session()

    def accept(self, event: SessionChanged) -> bool:
        active = self._session_info.active_console_session()
        matches_active = event.session_id == active
        if event.kind in ("logoff", "console_disconnect") and (matches_active or event.session_id == self._last_active):
            self._last_active = None if matches_active else active
            return True
        if matches_active or self._last_active is None:
            self._last_active = active
        return matches_active
