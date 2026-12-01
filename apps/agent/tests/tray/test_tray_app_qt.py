"""Owner: SV-UI · Task: T-016 — Qt adapter (skipped when PySide6 is not installed)."""

import os

import pytest
from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from tray.prefs import PrefsStore
from tray.presenter import TrayPresenter

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
QtWidgets = pytest.importorskip("PySide6.QtWidgets")
from tray.app import TrayApp  # noqa: E402


@pytest.fixture(scope="module")
def qapp():
    return QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


def _make(tmp_path, loc="vi"):
    tr = Translator(locale=loc)
    prefs = PrefsStore(tmp_path / "prefs.json")
    return tr, prefs, TrayApp(tr, TrayPresenter(tr), prefs)


def test_f6_2_retranslate_updates_menu_without_restart(qapp, tmp_path):
    _tr, prefs, app = _make(tmp_path)
    assert app.actions["today"].text() == "Hôm nay em đã dùng gì"
    app.switch("en")
    assert app.actions["today"].text() == "What I used today"
    assert app.lang_actions["en"].isChecked() and prefs.load_locale() == "en"


def test_nt1_handle_status_sets_tooltip(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path, "en")
    app.handle(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=600, quota_sec=5400))
    assert app.icon.toolTip() == "10 minutes left today"


def test_nt1_left_click_toggles_flyout_and_keeps_context_menu(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path)
    assert app.icon.contextMenu() is app.menu
    assert not app.popup.isVisible()
    app._on_activated(QtWidgets.QSystemTrayIcon.ActivationReason.Trigger)
    assert app.popup.isVisible()
    app.popup.hide()
    assert not app.popup.isVisible()


def test_f6_2_popup_retranslates_live_and_emits_signals(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path)
    app.handle(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=2520, quota_sec=5400))
    app._on_activated(QtWidgets.QSystemTrayIcon.ActivationReason.Trigger)
    assert app.popup.headline_label.text() == "Còn 42 phút hôm nay"

    app.switch("en")
    assert app.popup.isVisible()
    assert app.popup.headline_label.text() == "42 minutes left today"
    assert "Ask for more time" in app.popup.request_buttons["more_time"].text()

    requests: list[str] = []
    views: list[str] = []
    app.child_request.connect(requests.append)
    app.open_view.connect(views.append)
    app.popup.request_buttons["more_time"].click()
    assert requests == ["more_time"] and not app.popup.isVisible()

    app.toggle_popup()
    app.popup.view_buttons["today"].click()
    assert views == ["today"] and not app.popup.isVisible()


def test_nt1_tray_loads_ogk_logo_asset(qapp, tmp_path):
    from tray.app import LOGO_PATH

    _tr, _prefs, app = _make(tmp_path)
    assert LOGO_PATH.is_file()
    assert not app.icon.icon().isNull()


def test_f3_3_popup_renders_segmented_bar_and_legend(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path)
    app.handle(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=660, quota_sec=5400, budgets={"games": 900}))
    app.handle(
        ipc.TodayReport(
            items=[
                ipc.TodayItem(subject="olm.vn", category="education", seconds=2400),
                ipc.TodayItem(subject="minecraft.exe", category="games", seconds=1800),
                ipc.TodayItem(subject="msedge.exe", category="uncategorized", seconds=540),
            ]
        )
    )
    app.toggle_popup()
    assert app.popup.segment_labels["study"].text() == "📚 Học tập: 40p"
    assert app.popup.segment_labels["play"].text() == "🎮 Chơi: 30/45p"
    assert app.popup.segment_labels["other"].text() == "🌐 Khác: 9p"
    assert not app.popup.time_bar.grab().isNull()

    w = float(app.popup.time_bar.width())
    assert app.popup.time_bar.tooltip_at(w * 0.1) == "📚 Học tập: 40p"
    assert app.popup.time_bar.tooltip_at(w * 0.6) == "🎮 Chơi: 30/45p"
    assert app.popup.time_bar.tooltip_at(w * 0.83) == "🌐 Khác: 9p"
    assert app.popup.time_bar.tooltip_at(w * 0.95) == "⚪ Còn lại: 11p"

    app.switch("en")
    assert app.popup.segment_labels["play"].text() == "🎮 Play: 30/45m"
    assert app.popup.time_bar.tooltip_at(w * 0.6) == "🎮 Play: 30/45m"
    app.popup.hide()


def test_nt4_blocked_window_opens_retranslates_and_emits_requests(qapp, tmp_path):
    from PySide6.QtCore import QEvent

    _tr, _prefs, app = _make(tmp_path)
    decision = ipc.DecisionView(
        kind="domain",
        subject="example-game.test",
        category="games",
        reason_code="category_blocked",
        set_by="Mẹ",
    )
    app.handle(ipc.ShowBlocked(decision=decision))
    win = app.blocked_window
    assert win.isVisible()
    assert win.title_label.text() == "Trang example-game.test bị chặn"
    assert win.category_label.text() == "Trò chơi"
    assert "Mẹ" in win.body_label.text()

    qapp.sendEvent(win, QEvent(QEvent.Type.WindowDeactivate))
    assert win.isVisible()

    app.switch("en")
    assert win.isVisible()
    assert win.title_label.text() == "example-game.test is blocked"
    assert win.category_label.text() == "Games"
    assert win.wrong_block_btn.text() == "I think this was blocked by mistake"
    assert win.more_time_btn.text() == "Ask for more time"
    assert win.close_btn.text() == "Close"

    requests: list[str] = []
    app.child_request.connect(requests.append)
    win.wrong_block_btn.click()
    assert requests == ["wrong_block"] and not win.isVisible()

    app.handle(ipc.ShowBlocked(decision=decision))
    win.more_time_btn.click()
    assert requests == ["wrong_block", "more_time"] and not win.isVisible()


def test_nt4_blocked_window_close_hides_cleanly(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path, "en")
    decision = ipc.DecisionView(
        kind="app",
        subject="minecraft.exe",
        category="games",
        reason_code="budget_exhausted",
        set_by="Dad",
        minutes=45,
    )
    app.handle(ipc.ShowBlocked(decision=decision))
    win = app.blocked_window
    assert win.isVisible()
    assert not hasattr(win, "close_x_btn")
    assert win.card.minimumWidth() >= 460
    assert not win.grab().isNull()

    win.close_btn.click()
    assert not win.isVisible()


def test_nt4_blocked_window_plain_text_escapes_html(qapp, tmp_path):
    from PySide6.QtCore import Qt

    _tr, _prefs, app = _make(tmp_path, "en")
    decision = ipc.DecisionView(
        kind="domain",
        subject="<b>evil</b>.test",
        category="games",
        reason_code="category_blocked",
        set_by="<i>Parent</i>",
    )
    app.handle(ipc.ShowBlocked(decision=decision))
    win = app.blocked_window
    assert win.title_label.textFormat() == Qt.TextFormat.PlainText
    assert win.body_label.textFormat() == Qt.TextFormat.PlainText
    assert "<b>evil</b>.test" in win.title_label.text()
    win.dismiss()
