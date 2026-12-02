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
    app.popup.view_buttons["rules"].click()
    assert views == ["rules"] and not app.popup.isVisible()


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


def test_f3_3_today_tab_switches_inline_inside_popup_and_retranslates(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path)
    app.handle(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=2280, quota_sec=5400, budgets={"games": 900}))
    app.handle(
        ipc.TodayReport(
            items=[
                ipc.TodayItem(subject="olm.vn", category="education", seconds=1200),
                ipc.TodayItem(subject="winword.exe", category="education", seconds=480),
                ipc.TodayItem(subject="minecraft.exe", category="games", seconds=1800),
            ]
        )
    )

    views: list[str] = []
    app.open_view.connect(views.append)

    app.toggle_popup()
    assert app.popup.stack.currentWidget() is app.popup.overview_page

    app.popup.view_buttons["today"].click()
    assert views == ["today"]
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is app.popup.today_view

    tv = app.popup.today_view
    assert tv.title_label.text() == "Hôm nay em đã dùng gì"
    assert tv.summary_label.text() == "Đã dùng 52 / 90 phút hôm nay"
    assert len(tv.row_widgets) == 6
    assert "olm.vn, winword.exe" in tv.row_widgets["education"].subjects_label.text()
    assert tv.row_widgets["games"].usage_label.text() == "30 / 45 phút (còn 15 phút)"

    app.switch("en")
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is tv
    assert tv.title_label.text() == "What I used today"
    assert tv.back_btn.text().endswith("Back")
    assert tv.row_widgets["games"].usage_label.text() == "30 / 45 min (15 min left)"

    tv.back_btn.click()
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is app.popup.overview_page

    app.popup.hide()
    app.actions["today"].trigger()
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is tv
    app.popup.hide()


def test_f3_3_today_view_plain_text_escapes_html(qapp, tmp_path):
    from PySide6.QtCore import Qt

    _tr, _prefs, app = _make(tmp_path, "en")
    app.handle(
        ipc.TodayReport(items=[ipc.TodayItem(subject="<b>evil</b>.test", category="uncategorized", seconds=120)])
    )
    tv = app.popup.today_view
    lbl = tv.row_widgets["uncategorized"].subjects_label
    assert lbl.textFormat() == Qt.TextFormat.PlainText
    assert "<b>evil</b>.test" in lbl.text()
