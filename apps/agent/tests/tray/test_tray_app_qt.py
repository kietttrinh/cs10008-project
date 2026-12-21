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

    requests: list[tuple[str, str]] = []
    views: list[str] = []
    app.child_request.connect(lambda kind, subj: requests.append((kind, subj)))
    app.open_view.connect(views.append)
    app.popup.request_buttons["more_time"].click()
    assert requests == [("more_time", "")] and not app.popup.isVisible()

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
    app.toggle_popup()
    assert app.popup.time_bar.isHidden()
    assert app.popup.budgets_label.text() == "⏱ Trò chơi: còn 15p"
    app.popup.hide()

    app.handle(
        ipc.TodayReport(
            items=[
                ipc.TodayItem(subject="study.example", category="education", seconds=2400),
                ipc.TodayItem(subject="minecraft.exe", category="games", seconds=1800),
                ipc.TodayItem(subject="msedge.exe", category="uncategorized", seconds=540),
            ]
        )
    )
    app.toggle_popup()
    assert not app.popup.time_bar.isHidden()
    assert app.popup.segment_labels["study"].text() == "📚 Học tập: 40p"
    assert app.popup.segment_labels["play"].text() == "🎮 Chơi: 30p"
    assert app.popup.segment_labels["other"].text() == "🌐 Khác: 9p"
    assert not app.popup.time_bar.grab().isNull()

    w = float(app.popup.time_bar.width())
    assert app.popup.time_bar.tooltip_at(w * 0.1) == "📚 Học tập: 40p"
    assert app.popup.time_bar.tooltip_at(w * 0.6) == "🎮 Chơi: 30p"
    assert app.popup.time_bar.tooltip_at(w * 0.83) == "🌐 Khác: 9p"
    assert app.popup.time_bar.tooltip_at(w * 0.95) == "⚪ Còn lại: 11p"

    app.switch("en")
    assert app.popup.segment_labels["play"].text() == "🎮 Play: 30m"
    assert app.popup.budgets_label.text() == "⏱ Games: 15m left"
    assert app.popup.time_bar.tooltip_at(w * 0.6) == "🎮 Play: 30m"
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
    assert win.wrong_block_btn.accessibleName() == "I think this was blocked by mistake"
    assert win.close_btn.text() == "Close"
    assert win.close_btn.accessibleName() == "Close"

    requests: list[tuple[str, str]] = []
    app.child_request.connect(lambda kind, subj: requests.append((kind, subj)))
    win.wrong_block_btn.click()
    assert requests == [("wrong_block", "example-game.test")] and not win.isVisible()


def test_nt4_blocked_window_close_hides_cleanly(qapp, tmp_path):
    from PySide6.QtCore import QEvent, Qt
    from PySide6.QtGui import QKeyEvent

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
    assert not win.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
    assert win.close_btn.isDefault()
    assert not win.grab().isNull()

    win.close_btn.click()
    assert not win.isVisible()

    # Esc key also dismisses cleanly; repeated same decision within dedupe_sec does not reopen.
    app.handle(ipc.ShowBlocked(decision=decision))
    assert not win.isVisible()  # deduped within 5 s
    win.presenter._recent.clear()
    app.handle(ipc.ShowBlocked(decision=decision))
    assert win.isVisible()
    qapp.sendEvent(win, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier))
    assert not win.isVisible()

    # Empty subject (e.g. schedule/quota) hides wrong_block_btn and never emits empty subject.
    empty_subj = ipc.DecisionView(kind="quota", subject="", category="", reason_code="quota_exhausted", set_by="")
    requests: list[tuple[str, str]] = []
    app.child_request.connect(lambda kind, subj: requests.append((kind, subj)))
    app.handle(ipc.ShowBlocked(decision=empty_subj))
    assert win.isVisible()
    assert win.wrong_block_btn.isHidden()
    win._on_wrong_block()
    assert requests == []
    win.dismiss()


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


def test_f3_3_today_tab_switches_inline_inside_popup_and_retranslates(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path)
    app.handle(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=2280, quota_sec=5400, budgets={"games": 900}))
    app.handle(
        ipc.TodayReport(
            items=[
                ipc.TodayItem(subject="study.example", category="education", seconds=1200),
                ipc.TodayItem(subject="winword.exe", category="education", seconds=480),
                ipc.TodayItem(subject="minecraft.exe", category="games", seconds=1800),
            ]
        )
    )

    views: list[str] = []
    app.open_view.connect(views.append)

    app.toggle_popup()
    assert app.popup.stack.currentWidget() is app.popup.overview_page
    overview_h = app.popup.sizeHint().height()
    overview_y = app.popup.y()

    app.popup.view_buttons["today"].click()
    assert views == ["today"]
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is app.popup.today_view

    tv = app.popup.today_view
    assert tv.title_label.text() == "Hôm nay em đã dùng gì"
    assert tv.summary_label.text() == "Đã dùng 52 / 90 phút hôm nay"
    assert tv.total_bar.value() == 58
    assert tv.row_widgets["adult"].isHidden()
    assert "study.example, winword.exe" in tv.row_widgets["education"].subjects_label.text()
    assert tv.row_widgets["games"].usage_label.text() == "30 phút · còn 15 phút"

    app.switch("en")
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is tv
    assert tv.title_label.text() == "What I used today"
    assert tv.back_btn.text().endswith("Back")
    assert tv.row_widgets["games"].usage_label.text() == "30 min · 15 min left"

    tv.back_btn.click()
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is app.popup.overview_page
    assert app.popup.sizeHint().height() == overview_h
    assert app.popup.y() == overview_y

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


def test_f1_4_grace_window_opens_retranslates_and_dismisses(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path)
    decision = ipc.DecisionView(
        kind="quota",
        subject="daily",
        category="games",
        reason_code="budget_exhausted",
        set_by="Mẹ",
        minutes=45,
    )
    now = [100.0]
    app.grace_window.presenter._clock = lambda: now[0]
    app.handle(ipc.GraceStart(seconds=60, decision=decision))
    win = app.grace_window
    assert win.isVisible()
    assert win.title_label.text() == "Lưu bài nhé!"
    assert "60" in win.body_label.text()
    assert "Mẹ" in win.reason_label.text()
    assert win.reason_label.textFormat() == win.reason_label.textFormat().PlainText

    now[0] += 17.0
    win._on_tick()
    assert win.presenter.remaining_sec == 43

    app.switch("en")
    assert win.isVisible()
    assert win.presenter.remaining_sec == 43
    assert win.title_label.text() == "Save your work!"
    assert "43" in win.body_label.text()
    assert win.done_btn.text() == "I've saved my work"
    assert win.more_time_btn.text() == "Ask for more time"

    requests: list[tuple[str, str]] = []
    app.child_request.connect(lambda kind, subj: requests.append((kind, subj)))
    win.more_time_btn.click()
    assert requests == [("more_time", "")]

    app.handle(ipc.LockNow(decision=decision))
    assert not win.isVisible()
    assert not win.timer.isActive()
    assert app.presenter.phase == "LOCKED"


def test_f1_4_done_button_hides_without_unlocking(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path, "en")
    decision = ipc.DecisionView(
        kind="quota",
        subject="daily",
        category="games",
        reason_code="budget_exhausted",
        set_by="Mom",
        minutes=45,
    )
    app.handle(ipc.GraceStart(seconds=60, decision=decision))
    assert app.grace_window.isVisible()
    assert app.presenter.phase == "GRACE"

    app.grace_window.done_btn.click()
    assert not app.grace_window.isVisible()
    assert app.presenter.phase == "GRACE"


def test_f1_4_grace_window_stays_visible_on_deactivate(qapp, tmp_path):
    from PySide6.QtCore import QEvent

    _tr, _prefs, app = _make(tmp_path, "vi")
    decision = ipc.DecisionView(
        kind="quota",
        subject="daily",
        category="games",
        reason_code="budget_exhausted",
        set_by="Mẹ",
        minutes=45,
    )
    app.handle(ipc.GraceStart(seconds=60, decision=decision))
    win = app.grace_window
    assert win.isVisible()

    qapp.sendEvent(win, QEvent(QEvent.Type.WindowDeactivate))
    assert win.isVisible()
    assert win.timer.isActive()
    win.dismiss()


def test_f1_4_grace_window_minimize_and_expand(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path, "vi")
    decision = ipc.DecisionView(
        kind="quota",
        subject="daily",
        category="games",
        reason_code="budget_exhausted",
        set_by="Mẹ",
        minutes=45,
    )
    now = [100.0]
    app.grace_window.presenter._clock = lambda: now[0]
    app.handle(ipc.GraceStart(seconds=60, decision=decision))
    win = app.grace_window
    assert not win.is_minimized
    assert not win.expanded_panel.isHidden()
    assert win.compact_panel.isHidden()

    win.minimize_btn.click()
    assert win.is_minimized
    assert win.expanded_panel.isHidden()
    assert not win.compact_panel.isHidden()
    assert "60s" in win.compact_label.text()

    now[0] += 1.0
    win._on_tick()
    assert "59s" in win.compact_label.text()

    win.expand_btn.click()
    assert not win.is_minimized
    assert not win.expanded_panel.isHidden()
    assert win.compact_panel.isHidden()
    assert "59" in win.body_label.text()
    win.dismiss()


def test_f1_4_grace_window_drag_moves_position(qapp, tmp_path):
    from PySide6.QtCore import QEvent, QPointF, Qt
    from PySide6.QtGui import QMouseEvent

    _tr, _prefs, app = _make(tmp_path, "en")
    decision = ipc.DecisionView(
        kind="quota",
        subject="daily",
        category="games",
        reason_code="budget_exhausted",
        set_by="Mom",
        minutes=45,
    )
    app.handle(ipc.GraceStart(seconds=60, decision=decision))
    win = app.grace_window
    win.move(200, 200)
    start_pos = win.pos()

    press = QMouseEvent(
        QEvent.Type.MouseButtonPress,
        QPointF(10, 10),
        QPointF(start_pos.x() + 10, start_pos.y() + 10),
        Qt.MouseButton.LeftButton,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    move = QMouseEvent(
        QEvent.Type.MouseMove,
        QPointF(10, 10),
        QPointF(start_pos.x() - 40, start_pos.y() - 30),
        Qt.MouseButton.NoButton,
        Qt.MouseButton.LeftButton,
        Qt.KeyboardModifier.NoModifier,
    )
    release = QMouseEvent(
        QEvent.Type.MouseButtonRelease,
        QPointF(10, 10),
        QPointF(start_pos.x() - 40, start_pos.y() - 30),
        Qt.MouseButton.LeftButton,
        Qt.MouseButton.NoButton,
        Qt.KeyboardModifier.NoModifier,
    )
    win.mousePressEvent(press)
    win.mouseMoveEvent(move)
    win.mouseReleaseEvent(release)

    assert win.pos().x() == start_pos.x() - 50
    assert win.pos().y() == start_pos.y() - 40
    win.dismiss()


def test_nt5_changes_tab_switches_inline_inside_popup_and_retranslates(qapp, tmp_path):
    from datetime import UTC, datetime, timedelta, timezone

    _tr, _prefs, app = _make(tmp_path, "vi")
    app.changes_presenter._display_tz = timezone(timedelta(hours=7))
    viewed: list[str] = []
    app.open_view.connect(viewed.append)

    # Before first PolicyChanges arrives, tab shows Loading... instead of a false "no changes"
    app.toggle_popup()
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is app.popup.overview_page
    overview_h = app.popup.sizeHint().height()
    overview_y = app.popup.y()

    app.popup.view_buttons["changes"].click()
    cv = app.popup.changes_view
    assert cv.empty_label.text() == "Đang tải…"
    assert not cv.empty_label.isHidden()

    # Receiving PolicyChanges while tab is already open refreshes and re-anchors popup
    app.handle(
        ipc.PolicyChanges(
            items=[
                ipc.AuditItemView(
                    ts=datetime(2026, 4, 15, 12, 30, tzinfo=UTC),
                    actor_display="Mẹ",
                    action_code="policy.quota_updated",
                    target="",
                    params={"day_type": "weekday", "from_min": 60, "to_min": 90},
                ),
                ipc.AuditItemView(
                    ts=datetime(2026, 4, 15, 12, 30, tzinfo=UTC),
                    actor_display="Mẹ",
                    action_code="policy.domain_blocked",
                    target="example-game.test",
                    params={},
                ),
                ipc.AuditItemView(
                    ts=datetime(2026, 4, 15, 11, 0, tzinfo=UTC),
                    actor_display="",
                    action_code="policy.first_applied",
                    target="",
                    params={},
                ),
            ]
        )
    )
    assert viewed == ["changes"]
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is cv
    assert cv.title_label.text() == "Bố mẹ đã thay đổi gì"
    assert cv.back_btn.text().endswith("Quay lại")
    assert "100" in cv.local_note_label.text()
    assert len(cv.row_widgets) == 2
    assert cv.row_widgets[0].summary_label.text() == "2 thay đổi"
    assert "Mẹ · 2026-04-15 19:30" in cv.row_widgets[0].meta_label.text()
    assert cv.row_widgets[0].detail_panel.isHidden()
    assert "Hệ thống · 2026-04-15 18:00" in cv.row_widgets[1].meta_label.text()

    # Click to expand batch details inline (no new window)
    cv.row_widgets[0].toggle_btn.click()
    assert not cv.row_widgets[0].detail_panel.isHidden()
    detail_texts = [lbl.text() for lbl in cv.row_widgets[0].detail_labels]
    assert any("60 → 90 phút" in text for text in detail_texts)
    assert any("example-game.test" in text for text in detail_texts)

    # Live VI -> EN retranslation keeps expanded state and uniform timestamp format
    app.switch("en")
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is cv
    assert cv.title_label.text() == "What my parents changed"
    assert cv.back_btn.text().endswith("Back")
    assert cv.row_widgets[0].summary_label.text() == "2 changes"
    assert "Mẹ · 2026-04-15 19:30" in cv.row_widgets[0].meta_label.text()
    assert not cv.row_widgets[0].detail_panel.isHidden()
    en_details = [lbl.text() for lbl in cv.row_widgets[0].detail_labels]
    assert any("60 → 90 min" in text for text in en_details)
    assert "System · 2026-04-15 18:00" in cv.row_widgets[1].meta_label.text()

    # Prepending a new change at the top must keep the previously expanded card open
    app.handle(
        ipc.PolicyChanges(
            items=[
                ipc.AuditItemView(
                    ts=datetime(2026, 4, 15, 13, 0, tzinfo=UTC),
                    actor_display="Bố",
                    action_code="command.add_minutes",
                    target="",
                    params={"minutes": 10},
                ),
                ipc.AuditItemView(
                    ts=datetime(2026, 4, 15, 12, 30, tzinfo=UTC),
                    actor_display="Mẹ",
                    action_code="policy.quota_updated",
                    target="",
                    params={"day_type": "weekday", "from_min": 60, "to_min": 90},
                ),
                ipc.AuditItemView(
                    ts=datetime(2026, 4, 15, 12, 30, tzinfo=UTC),
                    actor_display="Mẹ",
                    action_code="policy.domain_blocked",
                    target="example-game.test",
                    params={},
                ),
                ipc.AuditItemView(
                    ts=datetime(2026, 4, 15, 11, 0, tzinfo=UTC),
                    actor_display="",
                    action_code="policy.first_applied",
                    target="",
                    params={},
                ),
            ]
        )
    )
    assert len(cv.row_widgets) == 3
    assert cv.row_widgets[0].detail_panel.isHidden()  # newly prepended card starts collapsed
    assert not cv.row_widgets[1].detail_panel.isHidden()  # shifted card stays expanded!

    # Click again to collapse
    cv.row_widgets[1].toggle_btn.click()
    assert cv.row_widgets[1].detail_panel.isHidden()

    cv.back_btn.click()
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is app.popup.overview_page
    assert app.popup.sizeHint().height() == overview_h
    assert app.popup.y() == overview_y

    app.popup.hide()
    app.actions["changes"].trigger()
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is cv
    app.popup.hide()


def test_nt5_changes_view_plain_text_escapes_html(qapp, tmp_path):
    from datetime import UTC, datetime

    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QLabel

    _tr, _prefs, app = _make(tmp_path, "en")
    app.handle(
        ipc.PolicyChanges(
            items=[
                ipc.AuditItemView(
                    ts=datetime(2026, 4, 15, 19, 30, tzinfo=UTC),
                    actor_display="<b>Mom</b>",
                    action_code="policy.domain_blocked",
                    target="<b>evil</b>.test",
                    params={},
                )
            ]
        )
    )
    cv = app.popup.changes_view
    card = cv.row_widgets[0]
    for lbl in cv.findChildren(QLabel):
        assert lbl.textFormat() == Qt.TextFormat.PlainText
    assert "<b>evil</b>.test" in card.summary_label.text()
    assert "<b>Mom</b>" in card.meta_label.text()


def test_f1_3_qt_lock_workstation_and_thread_safe_bridge_wiring(qapp, tmp_path):
    import threading

    from tray.__main__ import LivePipeAdapter
    from tray.app import TrayApp
    from tray.bridge import NamedPipeBridge
    from tray.desktop import FakeDesktopMonitor
    from tray.prefs import PrefsStore
    from tray.presenter import TrayPresenter

    tr = Translator(locale="en")
    prefs = PrefsStore(tmp_path / "prefs.json")
    desktop = FakeDesktopMonitor(idle_sec=4, fg_exe="notepad.exe")
    app = TrayApp(tr, TrayPresenter(tr), prefs, on_lock=desktop.lock)

    decision = ipc.DecisionView(kind="quota", subject="", category="", reason_code="quota_exhausted", set_by="Mom")
    app.handle(ipc.ShowLockScreen(generation=1, decision=decision))
    assert desktop.lock_calls == 0

    app.handle(ipc.LockNow(decision=decision))
    assert desktop.lock_calls == 1

    # Verify a message emitted from a worker thread safely updates TrayApp on the Qt thread.
    bridge = NamedPipeBridge(transport_factory=lambda: None, session_id=1)  # type: ignore[arg-type,return-value]
    adapter = LivePipeAdapter(app, bridge, desktop)
    worker = threading.Thread(
        target=lambda: adapter.message_received.emit(
            ipc.StatusUpdate(phase="ACTIVE", remaining_sec=600, quota_sec=3600)
        )
    )
    worker.start()
    worker.join(timeout=2)
    qapp.processEvents()

    assert app.icon.toolTip() == "10 minutes left today"
    adapter.stop()


def test_nt4_blocked_window_dismissed_on_grace_and_lock(qapp, tmp_path):
    _tr, _prefs, app = _make(tmp_path, "en")
    domain_decision = ipc.DecisionView(
        kind="domain",
        subject="example-game.test",
        category="games",
        reason_code="category_blocked",
        set_by="Mom",
    )
    quota_decision = ipc.DecisionView(
        kind="quota",
        subject="",
        category="",
        reason_code="quota_exhausted",
        set_by="Mom",
    )

    # 1) Open BlockedWindow, then GraceStart arrives -> BlockedWindow must dismiss.
    app.handle(ipc.ShowBlocked(decision=domain_decision))
    assert app.blocked_window.isVisible()
    app.handle(ipc.GraceStart(seconds=60, decision=quota_decision))
    assert not app.blocked_window.isVisible()
    assert app.grace_window.isVisible()
    app.grace_window.dismiss()

    # 2) Return to ACTIVE, open another BlockedWindow, then LockNow arrives -> must dismiss.
    app.handle(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=600, quota_sec=3600))
    app.handle(
        ipc.ShowBlocked(
            decision=ipc.DecisionView(
                kind="app",
                subject="minecraft.exe",
                category="games",
                reason_code="app_blocked",
                set_by="Mom",
            )
        )
    )
    assert app.blocked_window.isVisible()
    app.handle(ipc.LockNow(decision=quota_decision))
    assert not app.blocked_window.isVisible()

    # 3) Return to ACTIVE, open another BlockedWindow, then ShowLockScreen arrives -> must dismiss.
    app.handle(ipc.StatusUpdate(phase="ACTIVE", remaining_sec=600, quota_sec=3600))
    app.handle(
        ipc.ShowBlocked(
            decision=ipc.DecisionView(
                kind="domain",
                subject="other-game.test",
                category="games",
                reason_code="category_blocked",
                set_by="Mom",
            )
        )
    )
    assert app.blocked_window.isVisible()
    app.handle(ipc.ShowLockScreen(generation=1, decision=quota_decision))
    assert not app.blocked_window.isVisible()
