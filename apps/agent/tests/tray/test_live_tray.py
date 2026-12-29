"""Owner: SV-UI · Task: T-022 — Pure-Python tests for DesktopMonitor, LiveTrayController, and LockNow."""

from __future__ import annotations

import sys
import time

import pytest
import structlog.testing
from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.desktop import FakeDesktopMonitor, WindowsDesktopMonitor, tick_delta_ms
from tray.live import LiveTrayController, ServiceWatchdog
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


class _StubLocker:
    def __init__(self, idle: int | None = 5, *, fail_lock: bool = False) -> None:
        self.idle = idle
        self.fail_lock = fail_lock
        self.lock_calls = 0

    def sample_activity(self) -> tuple[int | None, int | None]:
        return self.idle, 0

    def lock(self) -> None:
        self.lock_calls += 1
        if self.fail_lock:
            raise OSError("lock_workstation_failed")


class _StubForeground:
    def __init__(self, exe: str | None = "Code.EXE") -> None:
        self.exe = exe

    def exe_name(self) -> str | None:
        return self.exe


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
    # Disconnected bridge must never raise out of a timer or Qt slot and must log send_failed.
    bridge = _FakeBridge(fail_send=ConnectionError("not connected"))
    desktop = FakeDesktopMonitor(idle_sec=3, fg_exe="notepad.exe")
    ctrl = LiveTrayController(bridge, desktop)
    with structlog.testing.capture_logs() as cap:
        ctrl.report_once()
        ctrl.on_view("today")
        assert ctrl.on_request_submitted(ipc.ChildRequest(kind="more_time", minutes=15, reason="homework")) is False
    assert bridge.sent == []
    assert [e["event"] for e in cap] == ["live_tray.send_failed"] * 4
    assert not hasattr(ctrl, "on_request")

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
    assert ctrl.on_request_submitted(ipc.ChildRequest(kind="more_time", minutes=15, reason="homework")) is True
    assert ctrl.on_request_submitted(ipc.ChildRequest(kind="wrong_block", subject="game.test")) is True
    assert ctrl.on_request_submitted("not-a-request") is False

    assert bridge.sent == [
        ipc.QueryView(view="today"),
        ipc.QueryView(view="rules"),
        ipc.ChildRequest(kind="more_time", minutes=15, reason="homework"),
        ipc.ChildRequest(kind="wrong_block", subject="game.test"),
    ]


def test_f1_3_idle_delta_handles_32bit_wraparound() -> None:
    assert tick_delta_ms(now_tick=5000, last_tick=2000) == 3000
    # Across 2**32 ms (~49.7 days) wraparound: 0xFFFFFFFF - 0xFFFFFF00 + 1 + 0x10 = 0x110 (272 ms).
    assert tick_delta_ms(now_tick=0x10, last_tick=0xFFFFFF00) == 0x110


def test_f1_3_windows_desktop_monitor_delegates_and_never_skips_lock() -> None:
    locker = _StubLocker(idle=None)
    fg = _StubForeground("Code.EXE")
    mon = WindowsDesktopMonitor(locker=locker, foreground=fg)

    # Locked desktop (UOI_IO -> None) returns None for idle_seconds, yet lock() still invokes locker.lock().
    assert mon.idle_seconds() is None
    assert mon.foreground_exe() == "Code.exe"
    mon.lock()
    assert locker.lock_calls == 1

    # Failed LockWorkStation logs desktop.lock_failed rather than raising.
    failing = _StubLocker(idle=10, fail_lock=True)
    mon_fail = WindowsDesktopMonitor(locker=failing, foreground=fg)
    with structlog.testing.capture_logs() as cap:
        mon_fail.lock()
    assert failing.lock_calls == 1
    assert any(e["event"] == "desktop.lock_failed" for e in cap)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows desktop monitor smoke test")
def test_f1_3_windows_desktop_monitor_smoke() -> None:
    mon = WindowsDesktopMonitor()
    idle = mon.idle_seconds()
    assert idle is None or idle >= 0
    fg = mon.foreground_exe()
    assert fg is None or (fg.endswith(".exe") and "\\" not in fg and "/" not in fg)


def test_nt1_watchdog_fires_at_tick_15_and_only_once() -> None:
    dog = ServiceWatchdog()
    assert [dog.tick(True) for _ in range(14)] == [False] * 14
    assert dog.tick(True) is True
    assert [dog.tick(True) for _ in range(30)] == [False] * 30


def test_nt1_watchdog_any_frame_resets_the_count() -> None:
    dog = ServiceWatchdog()
    for _ in range(14):
        dog.tick(True)
    dog.frame_received()
    assert [dog.tick(True) for _ in range(14)] == [False] * 14
    assert dog.tick(True) is True


def test_nt1_watchdog_does_not_count_without_a_lock() -> None:
    dog = ServiceWatchdog()
    assert not any(dog.tick(False) for _ in range(40))
    for _ in range(14):
        dog.tick(True)
    assert dog.tick(False) is False  # the lock was cleared: the count starts again
    assert [dog.tick(True) for _ in range(14)] == [False] * 14


def test_f1_1_watchdog_counts_ticks_not_elapsed_time(monkeypatch: pytest.MonkeyPatch) -> None:
    # A PC that slept for an hour: the clocks jump, but no timer tick was delivered.
    dog = ServiceWatchdog()
    for name in ("monotonic", "time", "perf_counter"):
        monkeypatch.setattr(time, name, lambda: 0.0)
    assert dog.tick(True) is False
    for name in ("monotonic", "time", "perf_counter"):
        monkeypatch.setattr(time, name, lambda: 3600.0)
    assert dog.tick(True) is False
