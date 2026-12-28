"""Owner: SV-UI · Task: T-035 — Pure-Python tests for BlockedPresenter and TrayPresenter ShowBlocked flow."""

from __future__ import annotations

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.presenter import TrayPresenter
from tray.windows.blocked_presenter import BlockedPresenter


def _domain_blocked() -> ipc.ShowBlocked:
    return ipc.ShowBlocked(
        decision=ipc.DecisionView(
            kind="domain",
            subject="example-game.test",
            category="games",
            reason_code="category_blocked",
            set_by="Mẹ",
        )
    )


def _app_blocked() -> ipc.ShowBlocked:
    return ipc.ShowBlocked(
        decision=ipc.DecisionView(
            kind="app",
            subject="minecraft.exe",
            category="games",
            reason_code="budget_exhausted",
            set_by="Bố",
            minutes=45,
        )
    )


def test_f6_4_blocked_presenter_renders_domain_and_app_vi_en() -> None:
    tr = Translator(locale="vi")
    presenter = BlockedPresenter(tr)

    dom_vi = presenter.show(_domain_blocked())
    assert dom_vi.icon_glyph == "globe"
    assert dom_vi.title == "Trang example-game.test bị chặn"
    assert dom_vi.category_label == "Trò chơi"
    assert "Trò chơi" in dom_vi.body and "Mẹ" in dom_vi.body
    assert dom_vi.wrong_block_label == "Con nghĩ trang này bị chặn nhầm"
    assert dom_vi.close_label == "Đóng"
    assert not tr.missing

    tr.set_locale("en")
    dom_en = presenter.snapshot()
    assert dom_en.title == "example-game.test is blocked"
    assert dom_en.category_label == "Games"
    assert "Games" in dom_en.body and "Mẹ" in dom_en.body
    assert dom_en.close_label == "Close"
    assert not tr.missing

    app_en = presenter.show(_app_blocked())
    assert app_en.icon_glyph == "puzzle"
    assert app_en.title == "minecraft.exe is paused"
    assert app_en.wrong_block_label == "I think this app was blocked by mistake"
    assert "45" in app_en.body and "Bố" in app_en.body
    assert not tr.missing


def test_f6_4_blocked_presenter_renders_schedule_and_quota_vi_en() -> None:
    sched_msg = ipc.ShowBlocked(
        decision=ipc.DecisionView(
            kind="schedule",
            subject="",
            category="",
            reason_code="schedule_closed",
            set_by="",
        )
    )
    quota_msg = ipc.ShowBlocked(
        decision=ipc.DecisionView(
            kind="quota",
            subject="",
            category="",
            reason_code="quota_exhausted",
            set_by="",
        )
    )
    for loc, exp_sched, exp_quota in (
        ("vi", "Đang trong giờ nghỉ", "Hết thời gian hôm nay"),
        ("en", "Break time right now", "Time is up for today"),
    ):
        tr = Translator(locale=loc)
        p = BlockedPresenter(tr)
        s_snap = p.show(sched_msg)
        assert s_snap.icon_glyph == "clock"
        assert s_snap.title == exp_sched
        assert s_snap.category_label == ""
        q_snap = p.show(quota_msg)
        assert q_snap.icon_glyph == "hourglass"
        assert q_snap.title == exp_quota
        assert q_snap.category_label == ""
        assert not q_snap.can_appeal
        assert not tr.missing, (loc, tr.missing)

    # Service sends budget_exhausted with minutes=None: must not raise KeyError('count').
    budget_none = ipc.ShowBlocked(
        decision=ipc.DecisionView(
            kind="app",
            subject="minecraft.exe",
            category="games",
            reason_code="budget_exhausted",
            set_by="Mẹ",
            minutes=None,
        )
    )
    for loc in ("vi", "en"):
        tr = Translator(locale=loc)
        snap = BlockedPresenter(tr).show(budget_none)
        assert "Mẹ" in snap.body
        assert snap.can_appeal
        assert not tr.missing, (loc, tr.missing)


def test_nt4_blocked_presenter_dedupes_repeated_and_alternating_subjects() -> None:
    now = [100.0]
    p = BlockedPresenter(Translator(locale="en"), dedupe_sec=5.0, clock=lambda: now[0])
    dom_a = ipc.ShowBlocked(
        decision=ipc.DecisionView(
            kind="domain", subject="a.test", category="games", reason_code="category_blocked", set_by="Mẹ"
        )
    )
    dom_b = ipc.ShowBlocked(
        decision=ipc.DecisionView(
            kind="domain", subject="b.test", category="games", reason_code="category_blocked", set_by="Mẹ"
        )
    )

    accepted = 0
    for i in range(20):
        now[0] += 0.1
        if p.accept(dom_a if i % 2 == 0 else dom_b) is not None:
            accepted += 1
    assert accepted == 2  # a.test once + b.test once, not 20

    now[0] += 5.0
    assert p.accept(dom_a) is not None  # after dedupe_sec expires, shown again


def test_f6_2_blocked_presenter_retranslates_without_losing_decision() -> None:
    tr = Translator(locale="vi")
    presenter = BlockedPresenter(tr)
    presenter.show(_app_blocked())

    vi_snap = presenter.snapshot()
    assert vi_snap.title == "Ứng dụng minecraft.exe tạm dừng"
    assert vi_snap.wrong_block_label == "Con nghĩ ứng dụng này bị chặn nhầm"
    assert "45" in vi_snap.body and "Bố" in vi_snap.body

    tr.set_locale("en")
    en_snap = presenter.snapshot()
    assert en_snap.title == "minecraft.exe is paused"
    assert "45" in en_snap.body and "Bố" in en_snap.body
    assert en_snap.wrong_block_label == "I think this app was blocked by mistake"
    assert en_snap.close_label == "Close"
    assert not tr.missing


def test_nt4_tray_presenter_emits_blocked_effect() -> None:
    tr = Translator(locale="en")
    tray = TrayPresenter(tr)
    msg = _domain_blocked()

    effect = tray.handle(msg)
    assert effect is not None
    assert effect.blocked == msg

    # ShowBlocked must not cover the grace countdown or locked screen.
    tray.handle(ipc.GraceStart(seconds=60, decision=msg.decision))
    assert tray.phase == "GRACE"
    assert tray.handle(msg) is None

    tray.handle(ipc.LockNow(decision=msg.decision))
    assert tray.phase == "LOCKED"
    assert tray.handle(msg) is None
