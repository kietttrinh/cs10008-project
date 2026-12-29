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
    assert app.actions["today"].text() == "Hôm nay con đã dùng gì"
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

    submitted: list[object] = []
    views: list[str] = []
    app.child_request_submitted.connect(submitted.append)
    app.open_view.connect(views.append)
    app.popup.request_buttons["more_time"].click()
    assert app.request_dialog.isVisible() and not app.popup.isVisible()
    assert submitted == []  # opening the dialog never sends a request before the child clicks Send
    app.request_dialog.dismiss()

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
    assert app.popup.budgets_label.text() == "Trò chơi: còn 15p"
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
    assert app.popup.segment_labels["study"].text() == "Học tập: 40p"
    assert app.popup.segment_labels["play"].text() == "Chơi: 30p"
    assert app.popup.segment_labels["other"].text() == "Khác: 9p"
    assert not app.popup.time_bar.grab().isNull()

    w = float(app.popup.time_bar.width())
    assert app.popup.time_bar.tooltip_at(w * 0.1) == "Học tập: 40p"
    assert app.popup.time_bar.tooltip_at(w * 0.6) == "Chơi: 30p"
    assert app.popup.time_bar.tooltip_at(w * 0.83) == "Khác: 9p"
    assert app.popup.time_bar.tooltip_at(w * 0.95) == "Còn lại: 11p"

    app.switch("en")
    assert app.popup.segment_labels["play"].text() == "Play: 30m"
    assert app.popup.budgets_label.text() == "Games: 15m left"
    assert app.popup.time_bar.tooltip_at(w * 0.6) == "Play: 30m"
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

    submitted: list[object] = []
    app.child_request_submitted.connect(submitted.append)
    win.wrong_block_btn.click()
    assert not win.isVisible()
    assert app.request_dialog.isVisible()
    assert app.request_dialog.subject_input.text() == "example-game.test"
    assert submitted == []
    app.request_dialog.dismiss()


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

    # Empty subject (e.g. schedule/quota) hides wrong_block_btn and never emits a request.
    empty_subj = ipc.DecisionView(kind="quota", subject="", category="", reason_code="quota_exhausted", set_by="")
    requests: list[object] = []
    assert not hasattr(app, "child_request")
    app.child_request_submitted.connect(requests.append)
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
    assert tv.title_label.text() == "Hôm nay con đã dùng gì"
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

    submitted: list[object] = []
    app.child_request_submitted.connect(submitted.append)
    win.more_time_btn.click()
    assert app.request_dialog.isVisible()
    assert submitted == []
    app.request_dialog.dismiss()

    app.handle(ipc.LockNow(decision=decision))
    assert not win.isVisible()
    assert not win.timer.isActive()
    assert app.presenter.phase == "LOCKED"


def test_f1_4_done_button_folds_the_card_and_keeps_counting(qapp, tmp_path):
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

    win = app.grace_window
    submitted: list[object] = []
    app.child_request_submitted.connect(submitted.append)
    win.done_btn.click()
    assert win.isVisible()  # T-127 Q1: the countdown never disappears (NT5)
    assert win.compact_panel.isVisible() and not win.expanded_panel.isVisible()
    assert win.timer.isActive()
    assert app.presenter.phase == "GRACE"
    assert submitted == []  # the service is told nothing and still locks after 60 s

    win.presenter._clock = lambda base=win.presenter._deadline: base - 20.0
    win._on_tick()
    assert "20" in win.compact_label.text()
    win.expand_btn.click()
    assert win.expanded_panel.isVisible()
    app.handle(ipc.LockNow(decision=decision))
    assert not win.isVisible()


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


def test_nt3_request_dialog_opens_submits_and_shows_update(qapp, tmp_path):
    from PySide6.QtCore import QEvent, Qt
    from PySide6.QtGui import QKeyEvent

    _tr, _prefs, app = _make(tmp_path, "vi")
    submitted: list[ipc.ChildRequest] = []
    app.child_request_submitted.connect(submitted.append)

    app.toggle_popup()
    app.popup.request_buttons["more_time"].click()
    dlg = app.request_dialog
    assert dlg.isVisible()
    assert dlg.title_label.text() == "Xin thêm giờ"
    assert dlg.send_btn.isEnabled()
    assert dlg.cancel_btn.text() == "Hủy"

    # Opening then pressing Esc must emit no request at all
    qapp.sendEvent(dlg, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier))
    assert not dlg.isVisible()
    assert submitted == []

    # Re-open and submit
    app.open_request("more_time")
    dlg.minute_buttons[30].click()
    dlg.reason_buttons["unfinished"].click()
    dlg.send_btn.click()
    assert submitted == [ipc.ChildRequest(kind="more_time", minutes=30, reason="unfinished")]
    assert not dlg.send_btn.isEnabled()
    assert dlg.cancel_btn.text() == "Đóng"
    assert not dlg.status_label.isHidden()
    assert "Chờ bố mẹ duyệt" in dlg.status_label.text()

    # Clicking Send again while disabled/submitted cannot double-submit
    dlg.send_btn.click()
    assert len(submitted) == 1

    # Closing and re-opening more_time while still pending must keep it locked as pending
    dlg.dismiss()
    app.open_request("more_time")
    assert dlg.isVisible()
    assert not dlg.send_btn.isEnabled()
    assert "Chờ bố mẹ duyệt" in dlg.status_label.text()

    # Live VI -> EN retranslation preserves selection and pending state
    app.switch("en")
    assert dlg.isVisible()
    assert dlg.title_label.text() == "Ask for more time"
    assert dlg.cancel_btn.text() == "Close"
    assert dlg.minute_buttons[30].isChecked()
    assert dlg.reason_buttons["unfinished"].isChecked()
    assert not dlg.send_btn.isEnabled()
    assert "Waiting" in dlg.status_label.text()

    # Kind-less update must NOT unlock more_time_pending
    app.handle(ipc.RequestUpdate(request_id="r0", status="rejected", kind=None))
    assert dlg.presenter.more_time_pending is True
    assert not dlg.send_btn.isEnabled()

    # Incoming approved RequestUpdate updates inline banner, unlocks send_btn, and suppresses duplicate toast
    toasts: list[tuple[str, str]] = []
    app.icon.showMessage = lambda title, body, *_args: toasts.append((title, body))  # type: ignore[method-assign]
    app.handle(ipc.RequestUpdate(request_id="r1", status="approved", kind="more_time", minutes=30))
    assert "+30 minutes!" in dlg.status_label.text()
    assert dlg.presenter.more_time_pending is False
    assert dlg.send_btn.isEnabled()
    assert toasts == []  # suppressed while dialog is visible

    # Esc dismisses the dialog; toast IS shown when dialog is closed
    more_time_h = dlg.sizeHint().height()
    qapp.sendEvent(dlg, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier))
    assert not dlg.isVisible()
    app.handle(ipc.RequestUpdate(request_id="r2", status="approved", kind="more_time", minutes=15))
    assert len(toasts) == 1

    # Bridge disconnect unlocks any pending more_time lock
    app.open_request("more_time")
    dlg.send_btn.click()
    assert dlg.presenter.more_time_pending is True
    app.on_disconnected()
    assert dlg.presenter.more_time_pending is False
    assert dlg.send_btn.isEnabled()

    # Pipe send failure unlocks more_time and shows retryable error instead of locking
    from tray.__main__ import LivePipeAdapter
    from tray.bridge import NamedPipeBridge
    from tray.desktop import FakeDesktopMonitor

    disconnected_bridge = NamedPipeBridge(transport_factory=lambda: None, session_id=1)  # type: ignore[arg-type,return-value]
    adapter = LivePipeAdapter(app, disconnected_bridge, FakeDesktopMonitor())
    dlg.send_btn.click()
    assert dlg.presenter.more_time_pending is False
    assert dlg.send_btn.isEnabled()
    assert "Cannot reach OGK" in dlg.status_label.text()
    app.child_request_submitted.disconnect(adapter._on_request_submitted)
    adapter.stop()
    dlg.dismiss()

    # wrong_block mode rejects URLs/free text, shrinks height cleanly, accepts domain, and resets input
    app.open_request("wrong_block")
    # While wrong_block is visible, an incoming more_time approval MUST still show a tray toast
    app.handle(ipc.RequestUpdate(request_id="r3", status="approved", kind="more_time", minutes=20))
    assert len(toasts) == 2
    assert dlg.isVisible()
    assert dlg.sizeHint().height() < more_time_h
    assert dlg.height() == dlg.sizeHint().height()
    assert not dlg.send_btn.isEnabled()
    dlg.subject_input.setText("https://study.example/page?a=1")
    assert not dlg.send_btn.isEnabled()
    assert not dlg.subject_hint_label.isHidden()
    dlg.subject_input.setText("study.example")
    assert dlg.send_btn.isEnabled()
    assert dlg.subject_hint_label.isHidden()
    dlg.subject_input.returnPressed.emit()
    assert submitted[-1] == ipc.ChildRequest(kind="wrong_block", subject="study.example", minutes=0, reason=None)
    assert dlg.subject_input.text() == ""
    assert not dlg.status_label.isHidden()
    assert "study.example" in dlg.status_label.text()
    assert dlg.cancel_btn.text() == "Close"
    assert not dlg.send_btn.isEnabled()
    assert dlg.height() >= dlg.card.height() + 16
    assert dlg.height() >= dlg.sizeHint().height()
    dlg.dismiss()


def test_nt3_request_dialog_plain_text_escapes_html(qapp, tmp_path):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QLabel

    _tr, _prefs, app = _make(tmp_path, "en")
    app.open_request("wrong_block", subject="<b>evil</b>.test")
    app.handle(
        ipc.RequestUpdate(request_id="r1", status="approved", kind="wrong_block", subject="<b>evil</b>.test\r\nspoof")
    )
    dlg = app.request_dialog
    for lbl in dlg.findChildren(QLabel):
        assert lbl.textFormat() == Qt.TextFormat.PlainText
    assert "<b>evil</b>.test" in dlg.status_label.text()
    assert "\n" not in dlg.status_label.text() and "\r" not in dlg.status_label.text()
    dlg.dismiss()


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
    assert app.lock_window.isVisible()
    app.lock_window.on_disconnected()


def test_nt1_lock_window_show_ack_help_panel_ask_more_time_and_clear(qapp, tmp_path):
    from PySide6.QtCore import QEvent, Qt
    from PySide6.QtGui import QCloseEvent, QKeyEvent

    _tr, _prefs, app = _make(tmp_path, "vi")
    acks: list[int] = []
    app.lock_screen_shown.connect(acks.append)
    decision = ipc.DecisionView(
        kind="quota",
        subject="",
        category="",
        reason_code="quota_exhausted",
        set_by="Mẹ",
        minutes=60,
    )

    app.handle(ipc.ShowLockScreen(generation=3, decision=decision))
    win = app.lock_window
    assert win.isVisible()
    assert acks == [3]
    assert win.title_label.text() == "Máy tính đang tạm khóa"
    assert "Mẹ" in win.reason_body_label.text()
    assert "111" in win.emergency_body_label.text()
    assert "113" in win.emergency_body_label.text()

    # Esc and Alt+F4 (closeEvent) cannot dismiss while active
    qapp.sendEvent(win, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier))
    close_ev = QCloseEvent()
    win.closeEvent(close_ev)
    assert not close_ev.isAccepted()
    assert win.isVisible()

    # Inline NT6 help panel opens on chip click (no URL input / address bar) and closes cleanly
    from PySide6.QtWidgets import QLineEdit

    win._enable_web_view = False  # avoid spawning Chromium subprocess in offscreen CI tests
    assert win.findChildren(QLineEdit) == []
    assert win.help_panel.isHidden()
    win.help_buttons["111.gov.vn"].click()
    assert not win.help_panel.isHidden()
    assert win.card.isHidden()
    assert win.help_panel_title.text() == "111.gov.vn"
    win.close_help_btn.click()
    assert win.help_panel.isHidden()
    assert not win.card.isHidden()

    # Clicking "Ask for more time" opens RequestDialog (T-049) on top without unlocking
    win.more_time_btn.click()
    assert app.request_dialog.isVisible()
    assert win.isVisible()
    app.request_dialog.dismiss()

    # Live VI -> EN switch via lock window button keeps lock active
    win.lang_buttons["en"].click()
    assert win.isVisible()
    assert win.title_label.text() == "This computer is paused"
    assert win.more_time_btn.text() == "Ask for more time"

    # Stale clear ignored; matching clear dismisses
    app.handle(ipc.ClearLockScreen(generation=2))
    assert win.isVisible()
    app.handle(ipc.ClearLockScreen(generation=3))
    assert not win.isVisible()

    # Pipe disconnect immediately dismisses an active lock (NT1)
    app.handle(ipc.ShowLockScreen(generation=4, decision=decision))
    assert win.isVisible()
    app.on_disconnected()
    assert not win.isVisible()


def test_nt4_lock_window_plain_text_escapes_html(qapp, tmp_path):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QLabel

    _tr, _prefs, app = _make(tmp_path, "en")
    decision = ipc.DecisionView(
        kind="quota",
        subject="",
        category="",
        reason_code="quota_exhausted",
        set_by="<b>Mom</b>",
        minutes=60,
    )
    app.handle(ipc.ShowLockScreen(generation=1, decision=decision))
    win = app.lock_window
    for lbl in win.findChildren(QLabel):
        assert lbl.textFormat() == Qt.TextFormat.PlainText
    assert "<b>Mom</b>" in win.reason_body_label.text()
    win.on_disconnected()


def test_nt5_rules_view_opens_retranslates_and_handles_summary(qapp, tmp_path):
    from datetime import UTC, datetime

    from ogk_core.domain.schedule import Schedule

    _tr, _prefs, app = _make(tmp_path, "vi")
    views: list[str] = []
    app.open_view.connect(views.append)

    # Opening before any RulesSummary arrives shows Loading and emits QueryView("rules")
    app.toggle_popup()
    app.popup.view_buttons["rules"].click()
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is app.popup.rules_view
    assert views == ["rules"]
    assert not app.popup.rules_view.empty_label.isHidden()
    assert app.popup.rules_view.empty_label.text() == _tr.t("common.loading")

    # Timeout before reply switches cleanly to calm waiting text
    app._on_rules_wait_timeout()
    assert app.popup.rules_view.empty_label.text() == _tr.t("rules.waiting")

    # Incoming RulesSummary populates all sections and hides empty label
    wd = Schedule.all_closed().with_range(0, 7 * 60, 21 * 60, True).to_b64()
    we = Schedule.all_open().to_b64()
    app.handle(
        ipc.RulesSummary(
            quota_weekday_min=90,
            quota_weekend_min=150,
            weekday_b64=wd,
            weekend_b64=we,
            category_budgets={"games": 45},
            category_verdicts={"education": "allow", "games": "limit", "adult": "block"},
            safesearch="strict",
            set_by="Mẹ",
            updated_at=datetime(2026, 4, 15, 12, 30, tzinfo=UTC),
            sites=[ipc.RuleItemView(subject="example-game.test", category="games", verdict="block")],
            apps=[ipc.RuleItemView(subject="minecraft.exe", category="games", verdict="limit")],
            sites_hidden=2,
            apps_hidden=1,
        )
    )
    rv = app.popup.rules_view
    assert rv.empty_label.isHidden()
    assert not rv.scroll.isHidden()
    assert len(rv.section_widgets) == 6
    assert "Mẹ" in rv.meta_label.text()

    # Live VI -> EN retranslation updates header and sections without re-querying
    app.switch("en")
    assert rv.title_label.text() == "My parents' rules"
    assert rv.back_btn.text() == "← Back"
    assert views == ["rules"]

    # Back returns to overview; right-click menu opens rules inline too
    rv.back_btn.click()
    assert app.popup.stack.currentWidget() is app.popup.overview_page
    app.popup.hide()
    app.actions["rules"].trigger()
    assert app.popup.isVisible()
    assert app.popup.stack.currentWidget() is rv
    assert views == ["rules", "rules"]
    app.popup.hide()


def test_nt5_rules_view_plain_text_escapes_html(qapp, tmp_path):
    from datetime import UTC, datetime

    from ogk_core.domain.schedule import Schedule
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QLabel

    _tr, _prefs, app = _make(tmp_path, "en")
    app.handle(
        ipc.RulesSummary(
            quota_weekday_min=60,
            quota_weekend_min=120,
            weekday_b64=Schedule.all_open().to_b64(),
            weekend_b64=Schedule.all_open().to_b64(),
            category_verdicts={"games": "block"},
            safesearch="strict",
            set_by="<b>Mom</b>",
            updated_at=datetime(2026, 4, 15, 12, 30, tzinfo=UTC),
            sites=[ipc.RuleItemView(subject="<b>evil</b>.test", category="games", verdict="block")],
        )
    )
    rv = app.popup.rules_view
    for lbl in rv.findChildren(QLabel):
        assert lbl.textFormat() == Qt.TextFormat.PlainText
    assert "<b>Mom</b>" in rv.meta_label.text()


class _SilentBridge:
    """A bridge whose service never answers; it only records what the adapter asks for."""

    def __init__(self) -> None:
        self.sent: list[ipc.TrayToService] = []
        self.disconnects = 0

    def send(self, msg: ipc.TrayToService) -> None:
        self.sent.append(msg)

    def stop(self) -> None:
        pass

    def request_disconnect(self) -> None:
        self.disconnects += 1


def _quota_lock(generation: int = 1) -> ipc.ShowLockScreen:
    decision = ipc.DecisionView(kind="quota", subject="", category="", reason_code="quota_exhausted", set_by="Mom")
    return ipc.ShowLockScreen(generation=generation, decision=decision)


def _locked_adapter(qapp, tmp_path, on_lock=None):
    from tray.__main__ import LivePipeAdapter
    from tray.desktop import FakeDesktopMonitor

    tr = Translator(locale="en")
    app = TrayApp(tr, TrayPresenter(tr), PrefsStore(tmp_path / "prefs.json"), on_lock=on_lock)
    bridge = _SilentBridge()
    desktop = FakeDesktopMonitor(idle_sec=4, fg_exe="notepad.exe")
    adapter = LivePipeAdapter(app, bridge, desktop)  # type: ignore[arg-type]
    adapter.connected.emit()
    adapter.message_received.emit(_quota_lock())
    qapp.processEvents()
    # The tests call _on_tick themselves; on a slow machine the real 1 s timer would add extra ticks.
    adapter.report_timer.stop()
    assert app.lock_active and app.lock_window.isVisible()
    return app, bridge, adapter


def test_nt1_watchdog_releases_lock_when_service_is_silent(qapp, tmp_path):
    app, bridge, adapter = _locked_adapter(qapp, tmp_path)
    # Through the timer's own signal: this also proves that the timer drives the watchdog.
    for _ in range(14):
        adapter.report_timer.timeout.emit()
    assert app.lock_active and bridge.disconnects == 0
    bridge.sent.clear()

    adapter.report_timer.timeout.emit()
    assert not app.lock_active and not app.lock_window.isVisible()
    assert bridge.disconnects == 1
    assert bridge.sent == []
    assert not adapter.report_timer.isActive()
    adapter.stop()


def test_nt1_silence_without_a_lock_does_not_disconnect(qapp, tmp_path):
    app, bridge, adapter = _locked_adapter(qapp, tmp_path)
    adapter.message_received.emit(ipc.ClearLockScreen(generation=1))
    qapp.processEvents()
    assert not app.lock_active
    for _ in range(20):
        adapter.report_timer.timeout.emit()
    assert bridge.disconnects == 0
    adapter.stop()


def test_nt1_queued_lock_is_ignored_after_release(qapp, tmp_path):
    from tray.desktop import FakeDesktopMonitor

    desktop = FakeDesktopMonitor()
    app, _bridge, adapter = _locked_adapter(qapp, tmp_path, on_lock=desktop.lock)
    for _ in range(14):
        adapter._on_tick()
    # Both frames wait in the Qt queue when the 15th tick releases the lock.
    adapter.message_received.emit(_quota_lock(2))
    adapter.message_received.emit(ipc.LockNow(decision=_quota_lock().decision))
    adapter._on_tick()
    qapp.processEvents()
    assert not app.lock_active and not app.lock_window.isVisible()
    assert desktop.lock_calls == 0

    adapter.connected.emit()
    adapter.message_received.emit(_quota_lock(1))
    qapp.processEvents()
    assert app.lock_active and app.lock_window.isVisible()
    assert adapter.report_timer.isActive()
    for _ in range(14):
        adapter._on_tick()
    assert app.lock_active  # the new connection starts with a fresh count
    adapter.stop()
    app.on_disconnected()


def test_nt1_regular_status_frames_keep_the_lock(qapp, tmp_path):
    app, bridge, adapter = _locked_adapter(qapp, tmp_path)
    for tick in range(1, 61):
        adapter._on_tick()
        if tick % 6 == 0:
            adapter.message_received.emit(ipc.StatusUpdate(phase="LOCKED", remaining_sec=0, quota_sec=3600))
            qapp.processEvents()
    assert app.lock_active and bridge.disconnects == 0
    adapter.stop()
    app.on_disconnected()


def test_nt1_disconnect_is_requested_even_when_the_dismissal_raises(qapp, tmp_path, monkeypatch):
    app, bridge, adapter = _locked_adapter(qapp, tmp_path)

    def broken() -> None:
        raise RuntimeError("window already gone")

    monkeypatch.setattr(app, "on_disconnected", broken)
    for _ in range(14):
        adapter._on_tick()
    with pytest.raises(RuntimeError):
        adapter._on_tick()
    assert bridge.disconnects == 1
    adapter.stop()
    app.lock_window.on_disconnected()
