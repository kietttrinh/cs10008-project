"""RequestDialog: child-friendly NT3 dialog to ask for more time or report a wrong block.

Owner: SV-UI · Task: T-049
"""

from __future__ import annotations

from ogk_core.protocol import ipc
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QCursor, QGuiApplication, QKeyEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray import theme
from tray.windows.request_presenter import (
    MAX_SUBJECT_LEN,
    MINUTE_PRESETS,
    REASONS,
    RequestKind,
    RequestPresenter,
    RequestSnapshot,
)

_MAX_CARD_WIDTH = 400
_MIN_CARD_WIDTH = 260
_TTL_POLL_MS = 1000


def _build_request_stylesheet(p: theme.Palette) -> str:
    return f"""
QWidget {{ font-family: {theme.FONT_SANS}; }}
QFrame#card {{
    background-color: {p.SURFACE};
    border: 1px solid {p.BORDER_SOFT};
    border-radius: 8px;
}}
QLabel#titleLabel {{ font-size: 13pt; font-weight: 700; color: {p.INK}; }}
QLabel#subtitleLabel {{ font-size: 9.5pt; color: {p.MUTED}; }}
QLabel#fieldLabel {{ font-size: 9.5pt; font-weight: 600; color: {p.INK}; }}
QLabel#hintLabel {{ font-size: 8.5pt; color: {p.WARN_TEXT}; }}
QPushButton#chipBtn {{
    background-color: {p.SURFACE_ALT};
    color: {p.INK};
    border: none;
    border-radius: 6px;
    padding: 7px 10px;
    min-height: 38px;
    font-size: 9.5pt;
    font-weight: 600;
}}
QPushButton#chipBtn:hover {{ background-color: {p.TONAL}; }}
QPushButton#chipBtn:focus {{ border: 2px solid {p.PRIMARY_TEXT}; }}
QPushButton#chipBtn:checked {{
    background-color: {p.PRIMARY};
    color: #FFFFFF;
}}
QPushButton#chipBtn:checked:focus {{ border: 2px solid {p.INK}; }}
QLineEdit#subjectInput {{
    background-color: {p.SURFACE_ALT};
    color: {p.INK};
    border: 1px solid {p.BORDER};
    border-radius: 6px;
    padding: 7px 10px;
    min-height: 24px;
    font-family: {theme.FONT_MONO};
    font-size: 9.5pt;
}}
QLineEdit#subjectInput:focus {{ border: 2px solid {p.PRIMARY}; background-color: {p.SURFACE}; }}
QLabel#statusBanner {{
    border: none;
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 9.5pt;
    font-weight: 600;
}}
QLabel#statusBanner[status="pending"] {{ background-color: {p.ICE_BG}; color: {p.PRIMARY_TEXT}; }}
QLabel#statusBanner[status="timeout"] {{ background-color: {p.WARN_BG}; color: {p.WARN_TEXT}; }}
QLabel#statusBanner[status="error"] {{ background-color: {p.DANGER_BG}; color: {p.DANGER_TEXT}; }}
QLabel#statusBanner[status="sent"] {{ background-color: {p.SUCCESS_BG}; color: {p.SUCCESS_TEXT}; }}
QLabel#statusBanner[status="approved"] {{ background-color: {p.SUCCESS_BG}; color: {p.SUCCESS_TEXT}; }}
QLabel#statusBanner[status="rejected"] {{ background-color: {p.WARN_BG}; color: {p.WARN_TEXT}; }}
QPushButton#sendBtn {{
    background-color: {p.PRIMARY};
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 9px 16px;
    font-size: 10pt;
    font-weight: 600;
    min-height: 38px;
}}
QPushButton#sendBtn:hover {{ background-color: {p.PRIMARY_DARK}; }}
QPushButton#sendBtn:focus {{ border: 2px solid {p.INK}; }}
QPushButton#sendBtn:disabled {{
    background-color: {p.NEUTRAL_TONAL};
    color: {p.MUTED};
}}
QPushButton#cancelBtn {{
    background-color: {p.TONAL};
    color: {p.INK};
    border: none;
    border-radius: 6px;
    padding: 9px 16px;
    font-size: 10pt;
    font-weight: 600;
    min-height: 38px;
}}
QPushButton#cancelBtn:hover {{ background-color: {p.TONAL_HOVER}; }}
QPushButton#cancelBtn:focus {{ border: 2px solid {p.PRIMARY_TEXT}; }}
"""


_STYLESHEET = _build_request_stylesheet(theme.LIGHT_PALETTE)


class RequestDialog(QWidget):
    """Display-only child request dialog; emits validated ipc.ChildRequest. Owner: SV-UI · Task: T-049"""

    request_submitted = Signal(object)

    def __init__(self, presenter: RequestPresenter, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.presenter = presenter
        self.setWindowFlags(
            Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.NoDropShadowWindowHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setStyleSheet(_STYLESHEET)
        self.minute_buttons: dict[int, QPushButton] = {}
        self.reason_buttons: dict[str, QPushButton] = {}
        self._ttl_timer = QTimer(self)
        self._ttl_timer.setInterval(_TTL_POLL_MS)
        self._ttl_timer.timeout.connect(self._on_ttl_tick)
        self._build_ui()
        self._apply(self.presenter.snapshot())

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(8, 8, 8, 8)
        self.card = QFrame(self)
        self.card.setObjectName("card")
        self.card.setFixedWidth(_MAX_CARD_WIDTH)
        outer.addWidget(self.card)

        col = QVBoxLayout(self.card)
        col.setContentsMargins(20, 18, 20, 18)
        col.setSpacing(10)

        self.title_label = QLabel("", self.card)
        self.title_label.setObjectName("titleLabel")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setWordWrap(True)

        self.subtitle_label = QLabel("", self.card)
        self.subtitle_label.setObjectName("subtitleLabel")
        self.subtitle_label.setTextFormat(Qt.TextFormat.PlainText)
        self.subtitle_label.setWordWrap(True)

        col.addWidget(self.title_label)
        col.addWidget(self.subtitle_label)
        col.addWidget(self._build_more_time_panel())
        col.addWidget(self._build_wrong_block_panel())

        self.status_label = QLabel("", self.card)
        self.status_label.setObjectName("statusBanner")
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.setWordWrap(True)
        col.addWidget(self.status_label)
        col.addLayout(self._build_actions())

    def _build_more_time_panel(self) -> QWidget:
        self.more_time_panel = QWidget(self.card)
        col = QVBoxLayout(self.more_time_panel)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(8)

        self.minutes_label = QLabel("", self.more_time_panel)
        self.minutes_label.setObjectName("fieldLabel")
        self.minutes_label.setTextFormat(Qt.TextFormat.PlainText)
        col.addWidget(self.minutes_label)

        min_row = QHBoxLayout()
        min_row.setSpacing(6)
        for mins in MINUTE_PRESETS:
            btn = QPushButton("", self.more_time_panel)
            btn.setObjectName("chipBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, m=mins: self._select_minutes(m))
            self.minute_buttons[mins] = btn
            min_row.addWidget(btn)
        col.addLayout(min_row)

        self.reason_label = QLabel("", self.more_time_panel)
        self.reason_label.setObjectName("fieldLabel")
        self.reason_label.setTextFormat(Qt.TextFormat.PlainText)
        col.addWidget(self.reason_label)

        for reason in REASONS:
            btn = QPushButton("", self.more_time_panel)
            btn.setObjectName("chipBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, r=reason: self._select_reason(r))
            self.reason_buttons[reason] = btn
            col.addWidget(btn)
        return self.more_time_panel

    def _build_wrong_block_panel(self) -> QWidget:
        self.wrong_block_panel = QWidget(self.card)
        col = QVBoxLayout(self.wrong_block_panel)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(6)

        self.subject_label = QLabel("", self.wrong_block_panel)
        self.subject_label.setObjectName("fieldLabel")
        self.subject_label.setTextFormat(Qt.TextFormat.PlainText)
        self.subject_input = QLineEdit(self.wrong_block_panel)
        self.subject_input.setObjectName("subjectInput")
        self.subject_input.setMaxLength(MAX_SUBJECT_LEN)
        self.subject_input.textChanged.connect(self._on_subject_changed)
        self.subject_input.returnPressed.connect(self._on_send)

        self.subject_hint_label = QLabel("", self.wrong_block_panel)
        self.subject_hint_label.setObjectName("hintLabel")
        self.subject_hint_label.setTextFormat(Qt.TextFormat.PlainText)
        self.subject_hint_label.setWordWrap(True)

        col.addWidget(self.subject_label)
        col.addWidget(self.subject_input)
        col.addWidget(self.subject_hint_label)
        return self.wrong_block_panel

    def _build_actions(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(8)
        self.send_btn = QPushButton("", self.card)
        self.send_btn.setObjectName("sendBtn")
        self.send_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.send_btn.clicked.connect(self._on_send)

        self.cancel_btn = QPushButton("", self.card)
        self.cancel_btn.setObjectName("cancelBtn")
        self.cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cancel_btn.clicked.connect(self.dismiss)

        row.addWidget(self.cancel_btn, 1)
        row.addWidget(self.send_btn, 2)
        QWidget.setTabOrder(self.subject_input, self.send_btn)
        QWidget.setTabOrder(self.send_btn, self.cancel_btn)
        return row

    def _select_minutes(self, minutes: int) -> None:
        self._apply(self.presenter.set_minutes(minutes))

    def _select_reason(self, reason: ipc.RequestReason) -> None:
        self._apply(self.presenter.set_reason(reason))

    def _on_subject_changed(self, text: str) -> None:
        self._apply(self.presenter.set_subject(text), sync_input=False)

    def _on_send(self) -> None:
        req, snap = self.presenter.submit()
        self._apply(snap)
        if req is not None:
            self.request_submitted.emit(req)

    def _on_ttl_tick(self) -> None:
        snap = self.presenter.check_timeout()
        if snap is not None:
            self._apply(snap)

    def _sync_ttl_timer(self) -> None:
        if self.isVisible() and self.presenter.more_time_pending:
            if not self._ttl_timer.isActive():
                self._ttl_timer.start()
        elif self._ttl_timer.isActive():
            self._ttl_timer.stop()

    def _apply(self, snap: RequestSnapshot, *, sync_input: bool = True) -> None:
        self.title_label.setText(snap.title)
        self.subtitle_label.setText(snap.subtitle)
        self.more_time_panel.setVisible(snap.kind == "more_time")
        self.wrong_block_panel.setVisible(snap.kind == "wrong_block")

        self.minutes_label.setText(snap.minutes_label)
        for mins, label in snap.minute_options:
            btn = self.minute_buttons[mins]
            btn.setText(label)
            btn.setChecked(mins == snap.selected_minutes)
            btn.setEnabled(snap.inputs_enabled)

        self.reason_label.setText(snap.reason_label)
        for reason, label in snap.reason_options:
            btn = self.reason_buttons[reason]
            btn.setText(label)
            btn.setChecked(reason == snap.selected_reason)
            btn.setEnabled(snap.inputs_enabled)

        self.subject_label.setText(snap.subject_label)
        self.subject_input.setPlaceholderText(snap.subject_placeholder)
        self.subject_input.setEnabled(snap.inputs_enabled)
        if sync_input and self.subject_input.text() != snap.subject:
            self.subject_input.setText(snap.subject)
        self.subject_hint_label.setText(snap.subject_hint)
        self.subject_hint_label.setVisible(bool(snap.subject_hint))

        self.status_label.setText(snap.status_text)
        self.status_label.setProperty("status", snap.status_kind)
        self.status_label.style().unpolish(self.status_label)
        self.status_label.style().polish(self.status_label)
        self.status_label.setVisible(bool(snap.status_text))

        self.send_btn.setText(snap.send_label)
        self.send_btn.setEnabled(snap.can_send)
        self.cancel_btn.setText(snap.cancel_label)
        self._fit_size()
        self._sync_ttl_timer()

    def _fit_size(self) -> None:
        screen = QGuiApplication.screenAt(QCursor.pos()) or QGuiApplication.primaryScreen()
        if screen is not None:
            avail_w = screen.availableGeometry().width()
            self.card.setFixedWidth(max(_MIN_CARD_WIDTH, min(_MAX_CARD_WIDTH, avail_w - 32)))
        if (card_lay := self.card.layout()) is not None:
            card_lay.invalidate()
            card_lay.activate()
        card_h = max(self.card.sizeHint().height(), self.card.minimumSizeHint().height())
        self.card.setFixedHeight(card_h)
        if (lay := self.layout()) is not None:
            lay.invalidate()
            lay.activate()
            m = lay.contentsMargins()
            self.setFixedSize(self.card.width() + m.left() + m.right(), card_h + m.top() + m.bottom())

    def _center_on_active_screen(self) -> None:
        screen = QGuiApplication.screenAt(QCursor.pos()) or QGuiApplication.primaryScreen()
        if screen is None:
            return
        avail = screen.availableGeometry()
        size = self.sizeHint()
        x = avail.left() + (avail.width() - size.width()) // 2
        y = avail.top() + (avail.height() - size.height()) // 2
        self.move(max(avail.left(), x), max(avail.top(), y))

    def open_request(self, kind: RequestKind, subject: str = "") -> None:
        """Reset dialog for a new child request and raise above any always-on-top window."""
        self._apply(self.presenter.open(kind, subject))
        self._center_on_active_screen()
        self.show()
        self._fit_size()
        self._center_on_active_screen()
        self._sync_ttl_timer()
        self.raise_()
        self.activateWindow()
        if kind == "wrong_block":
            self.subject_input.setFocus()
        else:
            self.send_btn.setFocus()

    def show_update(self, msg: ipc.RequestUpdate) -> None:
        """Apply incoming RequestUpdate to the inline banner (if open or pending)."""
        self._apply(self.presenter.apply_update(msg))

    def on_disconnected(self) -> None:
        """Release local pending lock when the service pipe disconnects."""
        self._apply(self.presenter.on_disconnected())

    def show_send_failed(self, kind: RequestKind) -> None:
        """Unlock and show an inline retryable error when the pipe send fails."""
        self._apply(self.presenter.mark_send_failed(kind))

    def apply_theme(self, dark: bool) -> None:
        """Apply Light or Dark solid tonal palette to RequestDialog."""
        theme.apply_stylesheet(self, _build_request_stylesheet(theme.palette(dark)))

    def retranslate(self) -> None:
        self._apply(self.presenter.snapshot(), sync_input=False)

    def dismiss(self) -> None:
        self._ttl_timer.stop()
        self.hide()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.dismiss()
            event.accept()
            return
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            if self.focusWidget() is self.cancel_btn:
                self.dismiss()
            elif self.send_btn.isEnabled():
                self._on_send()
            event.accept()
            return
        super().keyPressEvent(event)
