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
