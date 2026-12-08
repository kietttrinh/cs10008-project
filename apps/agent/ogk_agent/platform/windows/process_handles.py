"""End a process through ONE handle, so the process that was checked is the process that dies.

The weak spot of "check the create time, then kill by PID" is the gap between the two steps:
Windows can give the PID to a new program in between. A handle has no such gap. It is bound
to one process when opened, so we open it, read the creation time FROM THE HANDLE, compare,
and call TerminateProcess on the same handle.

The decision logic (`terminate_by_handle`) is plain Python and tested on every OS with
`platform/fake/process_handles.py`. Only `Win32ProcessHandleApi` touches pywin32, and it
imports it lazily so this module also loads on macOS and Linux.

Owner: SV-Client · Task: T-030 (review item S7)
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime

from ogk_agent.platform.ports import ProcessHandleApi, ProcessHandleError

_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_FILETIME_TO_EPOCH_SECONDS = 11_644_473_600  # seconds between 1601-01-01 and 1970-01-01
_TOLERANCE_SECONDS = 0.001
_EXIT_CODE = 1


def filetime_to_epoch(value: object) -> float:
    """Turn what pywin32 gives for a creation time into epoch seconds (like psutil).

    A Windows FILETIME counts 100 ns steps since 1601. Depending on the pywin32 version the
    value arrives as that integer or as a `datetime` (naive means UTC), so both are accepted.
    Anything else is a TypeError rather than a silent guess.
    """
    if isinstance(value, bool):
        raise TypeError("unsupported creation time")
    if isinstance(value, int):
        return value / 10_000_000 - _FILETIME_TO_EPOCH_SECONDS
    if isinstance(value, datetime):
        return (value if value.tzinfo is not None else value.replace(tzinfo=UTC)).timestamp()
    raise TypeError("unsupported creation time")


def terminate_by_handle(api: ProcessHandleApi, pid: int, create_time: float) -> bool:
    """End `pid` only if the process behind the opened handle was created at `create_time`.

    True means the OS accepted the termination request. Any failure (cannot open, cannot
    read, different process, cannot end) is False, and the handle is always closed.
    """
    try:
        handle = api.open(pid)
    except ProcessHandleError:
        return False
    try:
        if abs(api.creation_time(handle) - create_time) > _TOLERANCE_SECONDS:
            return False
        api.terminate(handle)
        return True
    except ProcessHandleError:
        return False
    finally:
        try:
            api.close(handle)
        except ProcessHandleError:
            pass


class Win32ProcessHandleApi:
    """`ProcessHandleApi` backed by pywin32 (Windows only)."""

    def open(self, pid: int) -> object:
        import pywintypes
        import win32api

        try:
            return win32api.OpenProcess(_PROCESS_TERMINATE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        except pywintypes.error:
            raise ProcessHandleError("open_failed") from None

    def creation_time(self, handle: object) -> float:
        import pywintypes
        import win32process

        try:
            return filetime_to_epoch(win32process.GetProcessTimes(handle)["CreationTime"])
        except (pywintypes.error, TypeError, KeyError):
            raise ProcessHandleError("query_failed") from None

    def terminate(self, handle: object) -> None:
        import pywintypes
        import win32api

        try:
            win32api.TerminateProcess(handle, _EXIT_CODE)
        except pywintypes.error:
            raise ProcessHandleError("terminate_failed") from None

    def close(self, handle: object) -> None:
        import pywintypes
        import win32api

        try:
            win32api.CloseHandle(handle)
        except pywintypes.error:
            raise ProcessHandleError("close_failed") from None


def available_handle_api() -> ProcessHandleApi | None:
    """The real handle API on Windows with pywin32; None elsewhere (callers then use psutil)."""
    if sys.platform != "win32":
        return None
    try:
        import win32api  # noqa: F401
        import win32process  # noqa: F401
    except ImportError:
        return None
    return Win32ProcessHandleApi()
