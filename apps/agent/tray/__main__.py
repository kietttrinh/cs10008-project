"""ogk-tray entry point (fake mode): QApplication + Translator + TrayApp, replays FakeServiceBridge demo_script().

Run: uv run python -m tray
Owner: SV-UI · Task: T-016
"""

from __future__ import annotations

import signal
import sys

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QSystemTrayIcon

from tray.app import TrayApp, _load_tray_icon
from tray.fake_bridge import demo_script
from tray.prefs import PrefsStore, default_prefs_path, initial_locale
from tray.presenter import TrayPresenter

DEMO_INTERVAL_MS = 3000
GRACE_DEMO_HOLD_MS = 15000


def _set_windows_app_id() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("OGK.Tray.1")
    except (AttributeError, OSError):
        pass


def main() -> int:
    signal.signal(signal.SIGINT, signal.SIG_DFL)  # Ctrl+C stops the dev demo
    _set_windows_app_id()
    app = QApplication(sys.argv)
    app.setApplicationName("OGK")
    app.setApplicationDisplayName("OGK")
    app.setWindowIcon(_load_tray_icon())
    app.setQuitOnLastWindowClosed(False)
    if not QSystemTrayIcon.isSystemTrayAvailable():
        print("System tray is not available", file=sys.stderr)
        return 1
    prefs = PrefsStore(default_prefs_path())
    tr = Translator(locale=initial_locale(prefs))
    tray = TrayApp(tr, TrayPresenter(tr), prefs)
    tray.show()
    script = iter(demo_script())
    timer = QTimer()
    timer.setInterval(DEMO_INTERVAL_MS)

    def tick() -> None:
        msg = next(script, None)
        if msg is None:
            timer.stop()
            return
        tray.handle(msg)
        timer.setInterval(GRACE_DEMO_HOLD_MS if isinstance(msg, ipc.GraceStart) else DEMO_INTERVAL_MS)

    timer.timeout.connect(tick)
    timer.start()
    QTimer.singleShot(0, tick)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
