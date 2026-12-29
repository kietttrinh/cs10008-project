"""ogk-tray entry point: QApplication + Translator + TrayApp.

Run live (connects to service pipe \\\\.\\pipe\\ogk): uv run python -m tray
Run demo (replays FakeServiceBridge demo_script()): uv run python -m tray --demo
Owner: SV-UI · Task: T-016, T-022
"""

from __future__ import annotations

import argparse
import signal
import sys
import threading

import structlog
from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtWidgets import QApplication, QSystemTrayIcon

from tray import theme
from tray.app import TrayApp, load_tray_icon
from tray.bridge import NamedPipeBridge
from tray.desktop import DesktopMonitor, FakeDesktopMonitor, WindowsDesktopMonitor
from tray.fake_bridge import demo_script
from tray.live import LiveTrayController, ServiceWatchdog
from tray.prefs import PrefsStore, default_prefs_path, initial_locale
from tray.presenter import TrayPresenter

DEMO_INTERVAL_MS = 3000
GRACE_DEMO_HOLD_MS = 15000
REPORT_INTERVAL_MS = 1000
log = structlog.get_logger(__name__)


class LivePipeAdapter(QObject):
    """Marshals NamedPipeBridge worker-thread callbacks onto the Qt main thread. Owner: SV-UI · Task: T-022"""

    message_received = Signal(object)
    connected = Signal()
    disconnected = Signal()

    def __init__(
        self,
        tray: TrayApp,
        bridge: NamedPipeBridge,
        desktop: DesktopMonitor,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._tray = tray
        self.bridge = bridge
        self.controller = LiveTrayController(bridge, desktop)
        self.watchdog = ServiceWatchdog()
        self._abandoned = False  # True from a watchdog release until the next connection
        self._thread: threading.Thread | None = None
        self.report_timer = QTimer(self)
        self.report_timer.setInterval(REPORT_INTERVAL_MS)
        self.report_timer.timeout.connect(self._on_tick)

        self.message_received.connect(self._on_message, Qt.ConnectionType.QueuedConnection)
        self.connected.connect(self._on_connected, Qt.ConnectionType.QueuedConnection)
        self.disconnected.connect(self.report_timer.stop, Qt.ConnectionType.QueuedConnection)
        self.disconnected.connect(tray.on_disconnected, Qt.ConnectionType.QueuedConnection)
        tray.open_view.connect(self.controller.on_view)
        tray.child_request_submitted.connect(self._on_request_submitted)
        tray.lock_screen_shown.connect(self.controller.on_lock_shown)

    def _on_request_submitted(self, req: object) -> None:
        if not self.controller.on_request_submitted(req) and isinstance(req, ipc.ChildRequest):
            self._tray.on_request_send_failed(req.kind)

    def _on_connected(self) -> None:
        self._abandoned = False
        self.watchdog.reset()
        self.controller.report_once()
        self.report_timer.start()

    def _on_message(self, msg: object) -> None:
        # Frames of an abandoned connection may still be queued; they must not lock again.
        if self._abandoned:
            return
        self.watchdog.frame_received()
        self._tray.handle(msg)

    def _on_tick(self) -> None:
        """Once a second: release a lock whose service went silent, otherwise report activity."""
        if self.watchdog.tick(self._tray.lock_active):
            self._release_silent_lock()
            return
        self.controller.report_once()

    def _release_silent_lock(self) -> None:
        """NT1: a service that stopped talking must not leave the child behind a lock."""
        self.report_timer.stop()
        self._abandoned = True
        # Disconnect first: if closing the window raises, the request is already made.
        self.bridge.request_disconnect()
        log.warning("tray.service_silent")
        self._tray.on_disconnected()

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self.bridge.run_loop,
            kwargs={
                "on_message": self.message_received.emit,
                "on_connect": self.connected.emit,
                "on_disconnect": self.disconnected.emit,
            },
            name="ogk-tray-pipe",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self.report_timer.stop()
        self.bridge.stop()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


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
    timer = QTimer(tray)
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
    theme.load_tray_fonts()
    app.setApplicationName("OGK")
    app.setApplicationDisplayName("OGK")
    app.setWindowIcon(load_tray_icon())
    app.setQuitOnLastWindowClosed(False)
    if not QSystemTrayIcon.isSystemTrayAvailable():
        print("System tray is not available", file=sys.stderr)
        return 1
    prefs = PrefsStore(default_prefs_path())
    tr = Translator(locale=initial_locale(prefs))
    desktop: DesktopMonitor = WindowsDesktopMonitor() if sys.platform == "win32" else FakeDesktopMonitor()
    tray = TrayApp(tr, TrayPresenter(tr), prefs, on_lock=None if args.demo else desktop.lock)
    tray.show()
    if args.demo:
        _demo_timer = _start_demo_timer(tray)
    else:
        try:
            bridge = NamedPipeBridge()
        except OSError as exc:
            log.error("tray.bridge_init_failed", error_type=type(exc).__name__)
            return 1
        adapter = LivePipeAdapter(tray, bridge, desktop, parent=tray)
        app.aboutToQuit.connect(adapter.stop)
        adapter.start()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
