"""Workstation locking for a process running in the interactive Windows session.

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes

_DESKTOP_RECEIVES_INPUT = 6  # UOI_IO
_TICKS_PER_SECOND = 10_000_000


class _LastInputInfo(ctypes.Structure):
    _fields_ = [("size", wintypes.UINT), ("tick", wintypes.DWORD)]


class WindowsLocker:
    """Ask Windows to show the lock screen from the visible developer console."""

    def lock(self) -> None:
        """Report a failed request so the console can show why it did not lock."""
        if not ctypes.windll.user32.LockWorkStation():
            raise OSError("lock_workstation_failed")

    def sample_activity(self) -> tuple[int | None, int | None]:
        """Read idle seconds on the interactive desktop and total seconds spent asleep."""
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        asleep_sec = self._sleep_seconds(kernel32)
        if not self._desktop_receives_input(user32, kernel32):
            return None, asleep_sec
        info = _LastInputInfo(size=ctypes.sizeof(_LastInputInfo))
        if not user32.GetLastInputInfo(ctypes.byref(info)):
            return None, asleep_sec
        # The last-input tick is 32-bit. Mask the subtraction so it works across wraparound.
        idle_ms = (kernel32.GetTickCount64() - info.tick) & 0xFFFFFFFF
        return idle_ms // 1000, asleep_sec

    @staticmethod
    def _desktop_receives_input(user32: ctypes.WinDLL, kernel32: ctypes.WinDLL) -> bool:
        """A secure desktop takes input away from the console when Windows locks."""
        user32.GetThreadDesktop.restype = wintypes.HANDLE
        user32.GetUserObjectInformationW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        desktop = user32.GetThreadDesktop(kernel32.GetCurrentThreadId())
        receives_input = wintypes.BOOL()
        ok = user32.GetUserObjectInformationW(
            desktop,
            _DESKTOP_RECEIVES_INPUT,
            ctypes.byref(receives_input),
            ctypes.sizeof(receives_input),
            None,
        )
        return bool(ok and receives_input.value)

    @staticmethod
    def _sleep_seconds(kernel32: ctypes.WinDLL) -> int | None:
        """The gap between these clocks grows during sleep, even if wall time changes."""
        kernel32.GetTickCount64.restype = ctypes.c_uint64
        awake_ticks = ctypes.c_uint64()
        if not kernel32.QueryUnbiasedInterruptTime(ctypes.byref(awake_ticks)):
            return None
        return kernel32.GetTickCount64() // 1000 - awake_ticks.value // _TICKS_PER_SECOND
