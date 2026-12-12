"""The executable name of the program in front, for a process in the child's session.

NT2: only the process id behind the foreground window is looked up. Nothing about the window
itself (its title or content) is read, and the path of the program is never returned.

Owner: SV-Client · Task: T-015
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes

from ogk_agent.platform.ports import ForegroundReader


class WindowsForegroundReader(ForegroundReader):
    """`ForegroundReader` backed by user32 and psutil.

    Owner: SV-Client · Task: T-015
    """

    def exe_name(self) -> str | None:
        import psutil

        user32 = ctypes.windll.user32
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        window = user32.GetForegroundWindow()
        if not window:  # for example while the screen is locked
            return None
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(window, ctypes.byref(pid))
        if not pid.value:
            return None
        try:
            return str(psutil.Process(pid.value).name())
        except (psutil.Error, OSError):  # the program ended, or access was refused
            return None
