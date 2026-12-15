"""Owner: SV-UI · Task: T-022 — Pure-Python tests for DesktopMonitor, LiveTrayController, and LockNow."""

from __future__ import annotations

import sys

import pytest
from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.desktop import FakeDesktopMonitor, WindowsDesktopMonitor, tick_delta_ms
from tray.live import LiveTrayController
from tray.presenter import TrayPresenter


class _FakeBridge:
    def __init__(self, *, fail_send: Exception | None = None) -> None:
        self.sent: list[ipc.TrayToService] = []
        self.fail_send = fail_send
        self.stopped = False

    def send(self, msg: ipc.TrayToService) -> None:
        if self.fail_send is not None:
            raise self.fail_send
        self.sent.append(msg)

    def stop(self) -> None:
        self.stopped = True


def test_f1_3_tray_presenter_emits_lock_workstation_on_lock_now() -> None:
    tr = Translator(locale="en")
    p = TrayPresenter(tr)
    decision = ipc.DecisionView(kind="quota", subject="", category="", reason_code="quota_exhausted", set_by="Mom")

    lock_eff = p.handle(ipc.LockNow(decision=decision))
    assert lock_eff is not None
    assert lock_eff.lock_workstation is True
    assert lock_eff.close_grace is True

    # Overlay mode ShowLockScreen must NOT call LockWorkStation.
    overlay_eff = p.handle(ipc.ShowLockScreen(generation=1, decision=decision))
    assert overlay_eff is not None
    assert overlay_eff.lock_workstation is False

    status_eff = p.handle(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=600, quota_sec=3600))
    assert status_eff is not None
    assert status_eff.lock_workstation is False


def test_nt2_live_controller_reports_idle_and_exe_only() -> None:
    bridge = _FakeBridge()
    desktop = FakeDesktopMonitor(idle_sec=7, fg_exe="Code.EXE")
    ctrl = LiveTrayController(bridge, desktop)

    ctrl.report_once()
    assert bridge.sent == [
        ipc.InputActivity(idle_sec=7),
        ipc.ForegroundApp(exe="Code.exe"),
    ]

    # When desktop is locked (idle=None, fg=None), nothing is sent.
    bridge.sent.clear()
    desktop.idle_sec = None
    desktop.fg_exe = None
    ctrl.report_once()
    assert bridge.sent == []


def test_nt1_live_controller_ignores_disconnected_send_and_invalid_exe() -> None:
    # Disconnected bridge must never raise out of a timer or Qt slot.
    bridge = _FakeBridge(fail_send=ConnectionError("not connected"))
    desktop = FakeDesktopMonitor(idle_sec=3, fg_exe="notepad.exe")
    ctrl = LiveTrayController(bridge, desktop)
    ctrl.report_once()
    ctrl.on_view("today")
    ctrl.on_request("more_time")

    # Full paths or non-.exe names must never be sent (NT2).
    ok_bridge = _FakeBridge()
    bad_desktop = FakeDesktopMonitor(idle_sec=1, fg_exe=r"C:\Windows\notepad.exe")
    LiveTrayController(ok_bridge, bad_desktop).report_once()
    assert ok_bridge.sent == [ipc.InputActivity(idle_sec=1)]


def test_nt3_live_controller_forwards_view_and_request() -> None:
    bridge = _FakeBridge()
    ctrl = LiveTrayController(bridge, FakeDesktopMonitor())

    ctrl.on_view("today")
    ctrl.on_view("rules")
    ctrl.on_view("unknown_view")  # ignored safely
    ctrl.on_request("more_time")
    ctrl.on_request("wrong_block", "game.test")
    ctrl.on_request("unknown_req")  # ignored safely

    assert bridge.sent == [
        ipc.QueryView(view="today"),
        ipc.QueryView(view="rules"),
        ipc.ChildRequest(kind="more_time"),
        ipc.ChildRequest(kind="wrong_block", subject="game.test"),
    ]


def test_f1_3_idle_delta_handles_32bit_wraparound() -> None:
    assert tick_delta_ms(now_tick=5000, last_tick=2000) == 3000
    # Across 2**32 ms (~49.7 days) wraparound: 0xFFFFFFFF - 0xFFFFFF00 + 1 + 0x10 = 0x110 (272 ms).
    assert tick_delta_ms(now_tick=0x10, last_tick=0xFFFFFF00) == 0x110


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop monitor smoke test")
def test_f1_3_windows_desktop_monitor_smoke() -> None:
    mon = WindowsDesktopMonitor()
    idle = mon.idle_seconds()
    assert idle is None or idle >= 0
    fg = mon.foreground_exe()
    assert fg is None or (fg.endswith(".exe") and "\\" not in fg and "/" not in fg)
