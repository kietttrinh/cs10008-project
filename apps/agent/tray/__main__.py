"""ogk-tray entry point: QApplication + Translator + TrayApp.

Run live (idle until service pipe is wired in T-015/T-022): uv run python -m tray
Run demo (replays FakeServiceBridge demo_script()): uv run python -m tray --demo
Owner: SV-UI · Task: T-016
"""

from __future__ import annotations

import argparse
import signal
import sys

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QSystemTrayIcon

from tray.app import TrayApp, load_tray_icon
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


def _start_demo_timer(tray: TrayApp) -> QTimer:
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
    return timer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ogk-tray")
    parser.add_argument("--demo", action="store_true", help="Replay FakeServiceBridge demo script")
    args, qt_args = parser.parse_known_args(argv)

    signal.signal(signal.SIGINT, signal.SIG_DFL)  # Ctrl+C stops the tray
    _set_windows_app_id()
    app = QApplication([sys.argv[0], *qt_args])
    app.setApplicationName("OGK")
    app.setApplicationDisplayName("OGK")
    app.setWindowIcon(load_tray_icon())
    app.setQuitOnLastWindowClosed(False)
    if not QSystemTrayIcon.isSystemTrayAvailable():
        print("System tray is not available", file=sys.stderr)
        return 1
    prefs = PrefsStore(default_prefs_path())
    tr = Translator(locale=initial_locale(prefs))
    tray = TrayApp(tr, TrayPresenter(tr), prefs)
    tray.show()
    _demo_timer = _start_demo_timer(tray) if args.demo else None
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
