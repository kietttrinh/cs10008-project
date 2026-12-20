"""LockScreenWindow: full-screen NT1/NT3/NT4/NT6 lock overlay with inline NT6 help panel.

Owner: SV-UI · Task: T-080
"""

from __future__ import annotations

from ogk_core.protocol import ipc
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QCloseEvent, QGuiApplication, QKeyEvent, QScreen
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray.windows.lock_presenter import LockScreenPresenter, LockSnapshot

_STYLESHEET = """
QWidget#lockBackdrop {
    background-color: #0F172A;
    font-family: "Segoe UI", sans-serif;
}
QFrame#lockCard {
    background-color: #FFFFFF;
    border: 2px solid #2563EB;
    border-radius: 18px;
}
QLabel#brandBadge { font-size: 11pt; font-weight: 700; color: #1E40AF; }
QPushButton#langPill {
    background-color: #F1F5F9;
    color: #334155;
    border: 1px solid #CBD5E1;
    border-radius: 8px;
    padding: 4px 10px;
    min-height: 30px;
    font-size: 9pt;
    font-weight: 700;
}
QPushButton#langPill:checked { background-color: #2563EB; color: #FFFFFF; border-color: #2563EB; }
QPushButton#langPill:focus { border: 2px solid #1E3A8A; }
QLabel#lockTitle { font-size: 18pt; font-weight: 700; color: #0F172A; }
QFrame#reasonBox {
    background-color: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 12px;
}
QLabel#reasonTitle { font-size: 11pt; font-weight: 700; color: #0F172A; }
QLabel#reasonBody { font-size: 10pt; color: #334155; }
QPushButton#moreTimeBtn {
    background-color: #2563EB;
    color: #FFFFFF;
    border: 2px solid transparent;
    border-radius: 11px;
    padding: 11px 18px;
    min-height: 44px;
    font-size: 10.5pt;
    font-weight: 700;
}
QPushButton#moreTimeBtn:hover { background-color: #1D4ED8; }
QPushButton#moreTimeBtn:focus { border: 2px solid #1E3A8A; }
QLabel#requestStatus {
    border-radius: 10px;
    padding: 8px 12px;
    font-size: 9.5pt;
    font-weight: 600;
}
QLabel#requestStatus[status="pending"] { background-color: #EFF6FF; color: #1E40AF; border: 1px solid #BFDBFE; }
QLabel#requestStatus[status="approved"] { background-color: #DCFCE7; color: #166534; border: 1px solid #86EFAC; }
QLabel#requestStatus[status="rejected"] { background-color: #FEF3C7; color: #92400E; border: 1px solid #FDE68A; }
QFrame#safetyBox {
    background-color: #FEF2F2;
    border: 1px solid #FECACA;
    border-radius: 12px;
}
QLabel#safetyHeading { font-size: 10pt; font-weight: 700; color: #991B1B; }
QLabel#safetyBody { font-size: 9.5pt; font-weight: 600; color: #7F1D1D; }
QLabel#helpHeading { font-size: 9pt; font-weight: 600; color: #334155; }
QPushButton#helpChip {
    background-color: #FFFFFF;
    color: #1E40AF;
    border: 1px solid #BFDBFE;
    border-radius: 8px;
    padding: 6px 10px;
    min-height: 36px;
    font-size: 9pt;
    font-weight: 600;
}
QPushButton#helpChip:hover { background-color: #EFF6FF; }
QPushButton#helpChip:focus { border: 2px solid #1D4ED8; }
QFrame#helpPanel {
    background-color: #EFF6FF;
    border: 1px solid #93C5FD;
    border-radius: 10px;
}
QLabel#helpPanelTitle { font-size: 9.5pt; font-weight: 700; color: #1E3A8A; }
QLabel#helpPanelBody { font-size: 9pt; color: #1E293B; }
QPushButton#closeHelpBtn {
    background-color: #FFFFFF;
    color: #0F172A;
    border: 1px solid #CBD5E1;
    border-radius: 8px;
    padding: 5px 12px;
    min-height: 32px;
    font-size: 9pt;
    font-weight: 600;
}
QPushButton#closeHelpBtn:hover { background-color: #E2E8F0; }
QLabel#secondaryNotice { font-size: 13pt; font-weight: 600; color: #CBD5E1; }
"""

_OVERLAY_FLAGS = Qt.WindowType.WindowStaysOnTopHint | Qt.WindowType.FramelessWindowHint | Qt.WindowType.Tool


def _plain_label(obj_name: str, parent: QWidget, *, wrap: bool = True) -> QLabel:
    lbl = QLabel("", parent)
    lbl.setObjectName(obj_name)
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setWordWrap(wrap)
    return lbl


class _SecondaryLockCover(QWidget):
    """Calm dark cover for secondary monitors while primary LockScreenWindow is active."""

    def __init__(self, notice: str, screen: QScreen, active_fn: object) -> None:
        super().__init__(None)
        self._active_fn = active_fn
        self.setObjectName("lockBackdrop")
        self.setWindowFlags(_OVERLAY_FLAGS)
        self.setStyleSheet(_STYLESHEET)
        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.notice_label = _plain_label("secondaryNotice", self)
        self.notice_label.setText(notice)
        self.notice_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.notice_label)
        self.setGeometry(screen.geometry())

    def closeEvent(self, event: QCloseEvent) -> None:
        if callable(self._active_fn) and self._active_fn():
            event.ignore()
            return
        super().closeEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape and callable(self._active_fn) and self._active_fn():
            event.accept()
            return
        super().keyPressEvent(event)


class LockScreenWindow(QWidget):
    """Full-screen overlay lock window (Option B, T-080); never unlocks locally. Owner: SV-UI · Task: T-080"""

    more_time_clicked = Signal()
    switch_lang_clicked = Signal(str)
    lock_shown = Signal(int)

    def __init__(self, presenter: LockScreenPresenter, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.presenter = presenter
        self.setObjectName("lockBackdrop")
        self.setWindowFlags(_OVERLAY_FLAGS)
        self.setStyleSheet(_STYLESHEET)
        self.lang_buttons: dict[str, QPushButton] = {}
        self.help_buttons: dict[str, QPushButton] = {}
        self._secondary_covers: list[_SecondaryLockCover] = []
        self._build_ui()
        self._apply(self.presenter.snapshot())

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 24, 24, 24)
        outer.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.card = QFrame(self)
        self.card.setObjectName("lockCard")
        self.card.setMaximumWidth(560)
        self.card.setMinimumWidth(360)
        outer.addWidget(self.card)

        col = QVBoxLayout(self.card)
        col.setContentsMargins(24, 20, 24, 20)
        col.setSpacing(12)
        col.addLayout(self._build_header())

        self.title_label = _plain_label("lockTitle", self.card)
        col.addWidget(self.title_label)
        col.addWidget(self._build_reason_box())

        self.more_time_btn = QPushButton("", self.card)
        self.more_time_btn.setObjectName("moreTimeBtn")
        self.more_time_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.more_time_btn.clicked.connect(self.more_time_clicked.emit)
        col.addWidget(self.more_time_btn)

        self.request_status_label = _plain_label("requestStatus", self.card)
        col.addWidget(self.request_status_label)
        col.addWidget(self._build_safety_box())

    def _build_header(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(8)
        self.brand_label = _plain_label("brandBadge", self.card, wrap=False)
        row.addWidget(self.brand_label)
        row.addStretch()
        for code in ("vi", "en"):
            btn = QPushButton("", self.card)
            btn.setObjectName("langPill")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, k=code: self.switch_lang_clicked.emit(k))
            self.lang_buttons[code] = btn
            row.addWidget(btn)
        return row

    def _build_reason_box(self) -> QFrame:
        box = QFrame(self.card)
        box.setObjectName("reasonBox")
        col = QVBoxLayout(box)
        col.setContentsMargins(14, 12, 14, 12)
        col.setSpacing(6)
        self.reason_title_label = _plain_label("reasonTitle", box)
        self.reason_body_label = _plain_label("reasonBody", box)
        col.addWidget(self.reason_title_label)
        col.addWidget(self.reason_body_label)
        return box

    def _build_safety_box(self) -> QFrame:
        box = QFrame(self.card)
        box.setObjectName("safetyBox")
        col = QVBoxLayout(box)
        col.setContentsMargins(14, 12, 14, 12)
        col.setSpacing(8)
        self.emergency_heading_label = _plain_label("safetyHeading", box)
        self.emergency_body_label = _plain_label("safetyBody", box)
        self.help_heading_label = _plain_label("helpHeading", box)
        col.addWidget(self.emergency_heading_label)
        col.addWidget(self.emergency_body_label)
        col.addWidget(self.help_heading_label)

        self._help_row = QHBoxLayout()
        self._help_row.setSpacing(6)
        for domain in self.presenter.snapshot().help_domains:
            btn = QPushButton(domain, box)
            btn.setObjectName("helpChip")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, d=domain: self._open_help(d))
            self.help_buttons[domain] = btn
            self._help_row.addWidget(btn)
        self._help_row.addStretch()
        col.addLayout(self._help_row)
        col.addWidget(self._build_help_panel(box))
        return box

    def _build_help_panel(self, parent: QWidget) -> QFrame:
        self.help_panel = QFrame(parent)
        self.help_panel.setObjectName("helpPanel")
        col = QVBoxLayout(self.help_panel)
        col.setContentsMargins(12, 10, 12, 10)
        col.setSpacing(6)
        top = QHBoxLayout()
        self.help_panel_title = _plain_label("helpPanelTitle", self.help_panel)
        self.close_help_btn = QPushButton("", self.help_panel)
        self.close_help_btn.setObjectName("closeHelpBtn")
        self.close_help_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_help_btn.clicked.connect(self._close_help)
        top.addWidget(self.help_panel_title, 1)
        top.addWidget(self.close_help_btn)
        self.help_panel_body = _plain_label("helpPanelBody", self.help_panel)
        col.addLayout(top)
        col.addWidget(self.help_panel_body)
        return self.help_panel

    def _open_help(self, domain: str) -> None:
        self._apply(self.presenter.select_help_domain(domain))

    def _close_help(self) -> None:
        self._apply(self.presenter.close_help_panel())

    def _apply(self, snap: LockSnapshot) -> None:
        self.brand_label.setText(f"🛡️ {snap.app_name}")
        self.title_label.setText(snap.title)
        self.reason_title_label.setText(snap.reason_title)
        self.reason_title_label.setVisible(bool(snap.reason_title))
        self.reason_body_label.setText(snap.reason_body)
        self.more_time_btn.setText(snap.more_time_label)
        self.more_time_btn.setAccessibleName(snap.more_time_label)

        self.request_status_label.setText(snap.request_status_text)
        self.request_status_label.setProperty("status", snap.request_status_kind)
        self.request_status_label.style().unpolish(self.request_status_label)
        self.request_status_label.style().polish(self.request_status_label)
        self.request_status_label.setVisible(bool(snap.request_status_text))

        self.emergency_heading_label.setText(snap.emergency_heading)
        self.emergency_body_label.setText(snap.emergency_body)
        self.help_heading_label.setText(snap.help_heading)
        self.help_panel_title.setText(snap.selected_help_domain)
        self.help_panel_body.setText(snap.help_panel_body)
        self.close_help_btn.setText(snap.close_help_label)
        self.help_panel.setVisible(bool(snap.selected_help_domain))

        self.lang_buttons["vi"].setText(snap.lang_vi_label)
        self.lang_buttons["vi"].setChecked(snap.locale == "vi")
        self.lang_buttons["en"].setText(snap.lang_en_label)
        self.lang_buttons["en"].setChecked(snap.locale == "en")
        for cover in self._secondary_covers:
            cover.notice_label.setText(snap.secondary_notice)

    def _clear_secondary_covers(self) -> None:
        for cover in self._secondary_covers:
            cover.hide()
            cover.deleteLater()
        self._secondary_covers.clear()

    def _cover_all_screens(self, notice: str) -> None:
        primary = QGuiApplication.primaryScreen()
        if primary is not None:
            self.setGeometry(primary.geometry())
        self._clear_secondary_covers()
        for scr in QGuiApplication.screens():
            if primary is not None and scr is primary:
                continue
            cover = _SecondaryLockCover(notice, scr, lambda: self.presenter.active)
            cover.show()
            cover.raise_()
            self._secondary_covers.append(cover)

    def show_lock(self, msg: ipc.ShowLockScreen) -> None:
        """Display the full-screen lock across all monitors and emit lock_shown(generation)."""
        snap = self.presenter.apply_show(msg)
        if snap is None:
            return
        self._apply(snap)
        self._cover_all_screens(snap.secondary_notice)
        self.show()
        self.raise_()
        self.activateWindow()
        self.more_time_btn.setFocus()
        self.lock_shown.emit(snap.generation)

    def clear_lock(self, msg: ipc.ClearLockScreen) -> None:
        """Dismiss the lock screen when generation matches or is 0."""
        snap = self.presenter.apply_clear(msg)
        if snap is None:
            return
        self._apply(snap)
        self.dismiss()

    def show_request_update(self, msg: ipc.RequestUpdate) -> None:
        """Update inline parent-reply status on the lock screen."""
        self._apply(self.presenter.apply_request_update(msg))

    def on_disconnected(self) -> None:
        """Dismiss immediately when the service pipe disconnects (NT1)."""
        self._apply(self.presenter.on_disconnected())
        self.dismiss()

    def retranslate(self) -> None:
        self._apply(self.presenter.snapshot())

    def dismiss(self) -> None:
        self._clear_secondary_covers()
        self.hide()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.presenter.active:
            event.ignore()
            return
        super().closeEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape and self.presenter.active:
            event.accept()
            return
        super().keyPressEvent(event)
