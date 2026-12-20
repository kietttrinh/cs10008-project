"""DesktopMonitor: child-session idle time, foreground .exe name (NT2), and LockWorkStation (F1.3).

Delegates Win32 API calls to ``ogk_agent.platform.windows`` (``WindowsLocker`` + ``WindowsForegroundReader``)
so no Win32 desktop code is duplicated outside ``platform/windows/``.

Owner: SV-UI · Task: T-022
"""

from __future__ import annotations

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


class _LockerPort(Protocol):
    def sample_activity(self) -> tuple[int | None, int | None]: ...
    def lock(self) -> None: ...


class _ForegroundPort(Protocol):
    def exe_name(self) -> str | None: ...


class WindowsDesktopMonitor:
    """Thin tray adapter over ogk_agent.platform.windows (WindowsLocker + WindowsForegroundReader).

    Owner: SV-UI · Task: T-022
    """

    def __init__(
        self,
        *,
        locker: _LockerPort | None = None,
        foreground: _ForegroundPort | None = None,
    ) -> None:
        if locker is None and sys.platform == "win32":
            from ogk_agent.platform.windows.lock import WindowsLocker

            locker = WindowsLocker()
        if foreground is None and sys.platform == "win32":
            from ogk_agent.platform.windows.foreground import WindowsForegroundReader

            foreground = WindowsForegroundReader()
        self._locker = locker
        self._foreground = foreground

    def idle_seconds(self) -> int | None:
        """Return idle seconds on the interactive desktop, or None when locked (UOI_IO) / unavailable."""
        if self._locker is None:
            return None
        try:
            idle_sec, _asleep = self._locker.sample_activity()
            return idle_sec
        except (AttributeError, OSError):
            return None

    def foreground_exe(self) -> str | None:
        """Return normalized foreground '<name>.exe' (NT2: no title, no path) or None."""
        if self._foreground is None:
            return None
        try:
            return normalize_exe_name(self._foreground.exe_name())
        except (AttributeError, OSError):
            return None

    def lock(self) -> None:
        """Call LockWorkStation() via WindowsLocker; never silently skipped on idle errors."""
        if self._locker is None:
            return
        try:
            self._locker.lock()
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
