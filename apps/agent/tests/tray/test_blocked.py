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
    assert dom_vi.icon_glyph == "🌐"
    assert dom_vi.title == "Trang example-game.test bị chặn"
    assert dom_vi.category_label == "Trò chơi"
    assert "Trò chơi" in dom_vi.body and "Mẹ" in dom_vi.body
    assert dom_vi.wrong_block_label == "Con nghĩ trang này bị chặn nhầm"
    assert dom_vi.more_time_label == "Xin thêm giờ"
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
    assert app_en.icon_glyph == "🧩"
    assert app_en.title == "minecraft.exe is paused"
    assert "45" in app_en.body and "Bố" in app_en.body
    assert not tr.missing


def test_f6_2_blocked_presenter_retranslates_without_losing_decision() -> None:
    tr = Translator(locale="vi")
    presenter = BlockedPresenter(tr)
    presenter.show(_app_blocked())

    vi_snap = presenter.snapshot()
    assert vi_snap.title == "Ứng dụng minecraft.exe tạm dừng"
    assert "45" in vi_snap.body and "Bố" in vi_snap.body

    tr.set_locale("en")
    en_snap = presenter.snapshot()
    assert en_snap.title == "minecraft.exe is paused"
    assert "45" in en_snap.body and "Bố" in en_snap.body
    assert en_snap.wrong_block_label == "I think this was blocked by mistake"
    assert en_snap.more_time_label == "Ask for more time"
    assert en_snap.close_label == "Close"
    assert not tr.missing


def test_nt4_tray_presenter_emits_blocked_effect() -> None:
    tr = Translator(locale="en")
    tray = TrayPresenter(tr)
    msg = _domain_blocked()

    effect = tray.handle(msg)
    assert effect is not None
    assert effect.blocked == msg
