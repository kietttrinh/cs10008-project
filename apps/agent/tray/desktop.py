"""DesktopMonitor: child-session idle time, foreground .exe name (NT2), and LockWorkStation (F1.3).

Owner: SV-UI · Task: T-022
"""

from __future__ import annotations

import ctypes
import sys
from typing import Protocol, runtime_checkable

import structlog

log = structlog.get_logger(__name__)


def tick_delta_ms(now_tick: int, last_tick: int) -> int:
    """Unsigned 32-bit tick delta in milliseconds (handles ~49.7-day wraparound)."""
    return (now_tick - last_tick) & 0xFFFFFFFF


def normalize_exe_name(name: str | None) -> str | None:
    """Return plain '<name>.exe' (NT2: no paths, no non-exe names) or None."""
    if not name or "\\" in name or "/" in name or ":" in name:
        return None
    if not name.lower().endswith(".exe") or len(name) <= 4:
        return None
    return name[:-4] + ".exe"


@runtime_checkable
class DesktopMonitor(Protocol):
    """Desktop operations needed by the child tray (NT1, NT2, F1.3). Owner: SV-UI · Task: T-022"""

    def idle_seconds(self) -> int | None: ...
    def foreground_exe(self) -> str | None: ...
    def lock(self) -> None: ...


class WindowsDesktopMonitor:
    """Win32 desktop monitor (user32/kernel32/psutil); never reads window titles (NT2). Owner: SV-UI · Task: T-022"""

    def idle_seconds(self) -> int | None:
        if sys.platform != "win32":
            return None
        from ctypes import wintypes

        class _LastInputInfo(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

        info = _LastInputInfo()
        info.cbSize = ctypes.sizeof(_LastInputInfo)
        try:
            ok = ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info))
            if not ok:
                return None
            kernel32 = ctypes.windll.kernel32
            kernel32.GetTickCount.restype = wintypes.DWORD
            now_tick = int(kernel32.GetTickCount())
            return tick_delta_ms(now_tick, int(info.dwTime)) // 1000
        except (AttributeError, OSError):
            return None

    def foreground_exe(self) -> str | None:
        if sys.platform != "win32":
            return None
        from ctypes import wintypes

        import psutil

        try:
            user32 = ctypes.windll.user32
            user32.GetForegroundWindow.restype = wintypes.HWND
            user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
            hwnd = user32.GetForegroundWindow()
            if not hwnd:
                return None
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if not pid.value:
                return None
            return normalize_exe_name(str(psutil.Process(pid.value).name()))
        except (AttributeError, OSError, psutil.Error):
            return None

    def lock(self) -> None:
        if sys.platform != "win32":
            return
        if self.idle_seconds() is None:
            return  # desktop already locked
        try:
            if not ctypes.windll.user32.LockWorkStation():
                log.warning("desktop.lock_failed", error_type="LockWorkStationReturnedFalse")
        except (AttributeError, OSError) as exc:
            log.warning("desktop.lock_failed", error_type=type(exc).__name__)


class FakeDesktopMonitor:
    """Deterministic in-memory DesktopMonitor for tests and non-Windows dev. Owner: SV-UI · Task: T-022"""

    def __init__(self, idle_sec: int | None = 0, fg_exe: str | None = None) -> None:
        self.idle_sec = idle_sec
        self.fg_exe = fg_exe
        self.lock_calls = 0

    def idle_seconds(self) -> int | None:
        return self.idle_sec

    def foreground_exe(self) -> str | None:
        return self.fg_exe

    def lock(self) -> None:
        self.lock_calls += 1
