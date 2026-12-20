"""Query a Windows process image through a handle bound to that process.

Owner: SV-Client · Task: T-101
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from typing import Any

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001


class Win32ProcessImage:
    """Small process API shared by the launcher and the service pipe.

    Owner: SV-Client · Task: T-101
    """

    def open_process(self, pid: int, access: int) -> Any:
        import win32api

        return win32api.OpenProcess(access, False, pid)

    def session_of_pid(self, pid: int) -> int | None:
        from ogk_agent.platform.windows.session import WtsSessionInfo

        return WtsSessionInfo().session_of_pid(pid)

    def image(self, handle: Any) -> str:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        query = kernel.QueryFullProcessImageNameW
        query.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
        query.restype = wintypes.BOOL
        path = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(path))
        if not query(int(handle), 0, path, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return path.value

    def creation_time(self, handle: Any) -> int:
        """Return the process creation FILETIME as an integer without rounding."""
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        query = kernel.GetProcessTimes
        time_pointer = ctypes.POINTER(wintypes.FILETIME)
        query.argtypes = (wintypes.HANDLE, time_pointer, time_pointer, time_pointer, time_pointer)
        query.restype = wintypes.BOOL
        created, exited, kernel_time, user_time = (wintypes.FILETIME() for _ in range(4))
        if not query(int(handle), *map(ctypes.byref, (created, exited, kernel_time, user_time))):
            raise ctypes.WinError(ctypes.get_last_error())
        return (created.dwHighDateTime << 32) | created.dwLowDateTime

    def close(self, handle: Any) -> None:
        handle.Close()
