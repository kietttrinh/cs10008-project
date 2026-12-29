"""Owner: SV-UI · Task: T-080 — Pure-Python tests for LockScreenPresenter and LockScreenShown ack."""

from __future__ import annotations

import pytest
from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.desktop import FakeDesktopMonitor
from tray.live import LiveTrayController
from tray.presenter import TrayPresenter
from tray.windows.lock_presenter import (
    EMERGENCY_NUMBERS,
    LockScreenPresenter,
    is_allowed_help_url,
    load_nt6_help_domains,
)


class _FakeBridge:
    def __init__(self) -> None:
        self.sent: list[ipc.TrayToService] = []

    def send(self, msg: ipc.TrayToService) -> None:
        self.sent.append(msg)

    def stop(self) -> None:
        pass


def _quota_decision(set_by: str = "Mẹ") -> ipc.DecisionView:
    return ipc.DecisionView(
        kind="quota",
        subject="",
        category="",
        reason_code="quota_exhausted",
        set_by=set_by,
        minutes=60,
    )


def test_nt1_lock_presenter_generation_ordering_and_clear() -> None:
    tr = Translator(locale="en")
    p = LockScreenPresenter(tr)

    snap1 = p.apply_show(ipc.ShowLockScreen(generation=5, decision=_quota_decision("Mom")))
    assert snap1 is not None and snap1.active is True and snap1.generation == 5

    # Stale show and stale clear are ignored
    assert p.apply_show(ipc.ShowLockScreen(generation=3, decision=_quota_decision("Dad"))) is None
    assert p.apply_clear(ipc.ClearLockScreen(generation=4)) is None
    assert p.active is True and p.generation == 5

    # Matching clear dismisses the lock
    cleared = p.apply_clear(ipc.ClearLockScreen(generation=5))
    assert cleared is not None and cleared.active is False and cleared.generation == 5

    # Newer show works, and generation=0 clear always dismisses
    snap2 = p.apply_show(ipc.ShowLockScreen(generation=6, decision=_quota_decision("Mom")))
    assert snap2 is not None and snap2.active is True
    cleared0 = p.apply_clear(ipc.ClearLockScreen(generation=0))
    assert cleared0 is not None and cleared0.active is False

    # Pipe disconnect dismisses and resets generation so a restarted service starting at gen=1 is accepted
    p.apply_show(ipc.ShowLockScreen(generation=10, decision=_quota_decision("Mom")))
    disc = p.on_disconnected()
    assert disc.active is False and p.generation == 0
    restarted = p.apply_show(ipc.ShowLockScreen(generation=1, decision=_quota_decision("Mom")))
    assert restarted is not None and restarted.active is True


def test_nt4_lock_presenter_renders_reason_help_panel_and_retranslates_vi_en() -> None:
    tr = Translator(locale="vi")
    p = LockScreenPresenter(tr)
    snap_vi = p.apply_show(ipc.ShowLockScreen(generation=1, decision=_quota_decision("Mẹ")))
    assert snap_vi is not None
    assert snap_vi.title == "Máy tính đang tạm khóa"
    assert "Mẹ" in snap_vi.reason_body
    assert snap_vi.more_time_label == "Xin thêm giờ"

    # Inline help panel opens only for NT6 allowlisted domains
    help_snap = p.select_help_domain("111.gov.vn")
    assert help_snap.selected_help_domain == "111.gov.vn"
    assert "111.gov.vn" in help_snap.help_panel_body and "111" in help_snap.help_panel_body
    p.select_help_domain("evil.example")  # ignored
    assert p.selected_help_domain == "111.gov.vn"

    # Parent reply status shown inline on lock screen
    upd = p.apply_request_update(ipc.RequestUpdate(request_id="r1", status="pending", kind="more_time"))
    assert upd.request_status_kind == "pending" and "Chờ bố mẹ" in upd.request_status_text

    # Live VI -> EN retranslation preserves active lock, help panel, and status
    tr.set_locale("en")
    snap_en = p.snapshot()
    assert snap_en.title == "This computer is paused"
    assert snap_en.more_time_label == "Ask for more time"
    assert "111.gov.vn" in snap_en.help_panel_body
    assert "Waiting" in snap_en.request_status_text

    closed_help = p.close_help_panel()
    assert closed_help.selected_help_domain == "" and closed_help.help_panel_body == ""
    assert not tr.missing


def test_nt6_lock_presenter_always_shows_emergency_and_nt6() -> None:
    domains = load_nt6_help_domains()
    assert "111.gov.vn" in domains
    for loc in ("vi", "en"):
        tr = Translator(locale=loc)
        p = LockScreenPresenter(tr)
        snap = p.snapshot()
        for num in EMERGENCY_NUMBERS:
            assert num in snap.emergency_body, (loc, num)
        assert "111.gov.vn" in snap.help_domains

        # Parent can add a school site, but can never remove mandatory NT6 domains
        updated = p.set_extra_help_domains(["school.edu.vn", "https://bad.url/path", "111.gov.vn"])
        assert "111.gov.vn" in updated.help_domains
        assert "school.edu.vn" in updated.help_domains
        assert len([d for d in updated.help_domains if d == "111.gov.vn"]) == 1
        assert all("bad.url" not in d for d in updated.help_domains)

        # Clearing extra domains still preserves all mandatory NT6 domains
        cleared = p.set_extra_help_domains([])
        assert "111.gov.vn" in cleared.help_domains
        assert "school.edu.vn" not in cleared.help_domains
        assert not tr.missing


def test_nt6_restricted_help_url_allowlist() -> None:
    allowed = ("111.gov.vn", "school.edu.vn")
    assert is_allowed_help_url("about:blank", allowed) is True
    assert is_allowed_help_url("https://111.gov.vn/", allowed) is True
    assert is_allowed_help_url("https://portal.school.edu.vn/help?a=1", allowed) is True

    # Reject non-HTTPS, external hosts, suffix spoofing, credentials, and JS/file schemes
    for bad in (
        "http://111.gov.vn/",
        "https://evil111.gov.vn/",
        "https://111.gov.vn.evil.test/",
        "https://user:pass@111.gov.vn/",  # pragma: allowlist secret
        "javascript:alert(1)",
        "file:///C:/Windows/win.ini",
        "https://youtube.com/",
    ):
        assert is_allowed_help_url(bad, allowed) is False, bad


def test_nt1_tray_presenter_and_live_controller_lock_screen_flow() -> None:
    tr = Translator(locale="en")
    tp = TrayPresenter(tr)
    show_msg = ipc.ShowLockScreen(generation=2, decision=_quota_decision("Mom"))
    eff_show = tp.handle(show_msg)
    assert eff_show is not None
    assert eff_show.show_lock_screen == show_msg
    assert eff_show.lock_workstation is False

    clear_msg = ipc.ClearLockScreen(generation=2)
    eff_clear = tp.handle(clear_msg)
    assert eff_clear is not None
    assert eff_clear.clear_lock_screen == clear_msg

    bridge = _FakeBridge()
    ctrl = LiveTrayController(bridge, FakeDesktopMonitor())
    ctrl.on_lock_shown(2)
    ctrl.on_lock_shown(0)  # invalid generation ignored
    assert bridge.sent == [ipc.LockScreenShown(generation=2)]


def _parent_lock(set_by: str) -> ipc.ShowLockScreen:
    decision = ipc.DecisionView(kind="schedule", subject="", category="", reason_code="parent_lock", set_by=set_by)
    return ipc.ShowLockScreen(generation=1, decision=decision)


@pytest.mark.parametrize(
    ("locale", "set_by", "line"),
    [
        ("vi", "Bố", "Người khóa máy: Bố."),
        ("en", "Dad", "Locked by: Dad."),
        ("vi", "", "Người khóa máy: Bố mẹ của bạn."),
        ("en", "  ", "Locked by: Your parent."),
    ],
)
def test_nt4_parent_lock_says_who_locked_the_pc(locale: str, set_by: str, line: str) -> None:
    """T-122: a parent who locks the PC set no rule, and an empty name still names a parent.

    "Bố" is also the first word of the Vietnamese reason ("Bố mẹ đang tạm khóa máy ..."), which names nobody.
    """
    tr = Translator(locale=locale)
    snap = LockScreenPresenter(tr).apply_show(_parent_lock(set_by))
    assert snap is not None
    assert snap.reason_body == f"{tr.t('reason.parent_lock')} {line}"
