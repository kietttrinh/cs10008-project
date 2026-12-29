"""GraceWindow: always-on-top, draggable, collapsible 60 s grace-period countdown card.

Owner: SV-UI · Task: T-023
"""

from __future__ import annotations

from ogk_core.protocol import ipc
from PySide6.QtCore import QPoint, Qt, QTimer, Signal
from PySide6.QtGui import QGuiApplication, QMouseEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLayout,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray import icons, theme
from tray.windows.grace_presenter import GracePresenter, GraceSnapshot


def _build_grace_stylesheet(p: theme.Palette) -> str:
    return f"""
QWidget {{ font-family: {theme.FONT_SANS}; }}
QFrame#card {{
    background-color: {p.SURFACE};
    border: 1px solid {p.BORDER_SOFT};
    border-radius: 8px;
}}
QLabel#iconLabel {{ padding: 0; }}
QLabel#titleLabel {{ font-size: 12.5pt; font-weight: 700; color: {p.INK}; }}
QLabel#bodyLabel {{
    font-family: {theme.FONT_MONO};
    font-size: 11pt;
    font-weight: 700;
    color: {p.WARN_TEXT};
}}
QLabel#compactLabel {{
    font-family: {theme.FONT_MONO};
    font-size: 11.5pt;
    font-weight: 700;
    color: {p.WARN_TEXT};
    padding: 2px 4px;
}}
QLabel#reasonLabel {{
    background-color: {p.WARN_BG};
    color: {p.INK};
    border: none;
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 9pt;
}}
QProgressBar#countdownBar {{
    background-color: {p.WARN_BG};
    border: none;
    border-radius: 4px;
    min-height: 8px;
    max-height: 8px;
}}
QProgressBar#countdownBar::chunk {{
    background-color: {p.AMBER_ACCENT};
    border-radius: 4px;
}}
QPushButton#toggleBtn {{
    background-color: {p.WARN_BG};
    color: {p.WARN_TEXT};
    border: none;
    border-radius: 6px;
    font-size: 10.5pt;
    font-weight: 700;
    min-width: 28px;
    max-width: 28px;
    min-height: 28px;
    max-height: 28px;
}}
QPushButton#toggleBtn:hover {{ background-color: {p.WARN_BORDER}; }}
QPushButton#doneBtn {{
    background-color: {p.AMBER_BTN};
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 9px 14px;
    font-size: 9.5pt;
    font-weight: 600;
    min-height: 40px;
}}
QPushButton#doneBtn:hover {{ background-color: #92400E; }}
QPushButton#moreTimeBtn {{
    background-color: {p.WARN_BG};
    color: {p.WARN_TEXT};
    border: none;
    border-radius: 6px;
    padding: 9px 14px;
    font-size: 9.5pt;
    font-weight: 600;
    min-height: 40px;
}}
QPushButton#moreTimeBtn:hover {{ background-color: {p.WARN_BORDER}; }}
"""


_STYLESHEET = _build_grace_stylesheet(theme.LIGHT_PALETTE)


class GraceWindow(QWidget):
    """Calm, always-on-top, draggable & collapsible 60 s countdown card. Owner: SV-UI · Task: T-023"""

    done_clicked = Signal()
    more_time_clicked = Signal()

    def __init__(self, presenter: GracePresenter, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.presenter = presenter
        self.is_minimized = False
        self._drag_offset: QPoint | None = None
        self.setWindowFlags(
            Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.NoDropShadowWindowHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setMinimumWidth(360)
        self.setStyleSheet(_STYLESHEET)

        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self._on_tick)

        self._build_ui()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSizeConstraint(QLayout.SizeConstraint.SetFixedSize)

        card = QFrame(self)
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(12, 12, 12, 12)
        card_layout.setSpacing(0)

        self.expanded_panel = self._build_expanded_panel(card)
        self.compact_panel = self._build_compact_panel(card)
        self.compact_panel.hide()

        card_layout.addWidget(self.expanded_panel)
        card_layout.addWidget(self.compact_panel)
        outer.addWidget(card)

    def _build_expanded_panel(self, parent: QWidget) -> QWidget:
        panel = QWidget(parent)
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(10)

        header = QHBoxLayout()
        header.setSpacing(8)
        self.icon_label = QLabel("", panel)
        self.icon_label.setObjectName("iconLabel")
        self.icon_label.setFixedSize(20, 20)
        self.icon_label.setPixmap(icons.render_pixmap("hourglass", 20, theme.LIGHT_PALETTE.AMBER_ACCENT))
        self.title_label = QLabel("", panel)
        self.title_label.setObjectName("titleLabel")
        self.minimize_btn = QPushButton("▾", panel)
        self.minimize_btn.setObjectName("toggleBtn")
        self.minimize_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.minimize_btn.clicked.connect(lambda: self.set_minimized(True))
        header.addWidget(self.icon_label)
        header.addWidget(self.title_label, 1)
        header.addWidget(self.minimize_btn)
        layout.addLayout(header)

        self.body_label = QLabel("", panel)
        self.body_label.setObjectName("bodyLabel")
        self.body_label.setWordWrap(True)
        layout.addWidget(self.body_label)

        self.progress_bar = QProgressBar(panel)
        self.progress_bar.setObjectName("countdownBar")
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setTextVisible(False)
        layout.addWidget(self.progress_bar)

        self.reason_label = QLabel("", panel)
        self.reason_label.setObjectName("reasonLabel")
        self.reason_label.setTextFormat(Qt.TextFormat.PlainText)
        self.reason_label.setWordWrap(True)
        layout.addWidget(self.reason_label)

        self._build_buttons(panel, layout)
        return panel

    def _build_compact_panel(self, parent: QWidget) -> QWidget:
        panel = QWidget(parent)
        row = QHBoxLayout(panel)
        row.setContentsMargins(4, 0, 2, 0)
        row.setSpacing(6)
        self.compact_icon = QLabel("", panel)
        self.compact_icon.setFixedSize(16, 16)
        self.compact_icon.setPixmap(icons.render_pixmap("hourglass", 16, theme.LIGHT_PALETTE.AMBER_ACCENT))
        self.compact_label = QLabel("", panel)
        self.compact_label.setObjectName("compactLabel")
        self.expand_btn = QPushButton("▴", panel)
        self.expand_btn.setObjectName("toggleBtn")
        self.expand_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.expand_btn.clicked.connect(lambda: self.set_minimized(False))
        row.addWidget(self.compact_icon)
        row.addWidget(self.compact_label)
        row.addWidget(self.expand_btn)
        return panel

    def _build_buttons(self, panel: QWidget, layout: QVBoxLayout) -> None:
        row = QHBoxLayout()
        row.setSpacing(8)
        self.done_btn = QPushButton("", panel)
        self.done_btn.setObjectName("doneBtn")
        self.done_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.done_btn.clicked.connect(self._on_done)
        self.more_time_btn = QPushButton("", panel)
        self.more_time_btn.setObjectName("moreTimeBtn")
        self.more_time_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.more_time_btn.clicked.connect(self.more_time_clicked.emit)
        row.addWidget(self.done_btn, 1)
        row.addWidget(self.more_time_btn, 1)
        layout.addLayout(row)

    def _apply(self, snap: GraceSnapshot) -> None:
        self.title_label.setText(snap.title)
        self.body_label.setText(snap.body)
        self.compact_label.setText(snap.compact_countdown)
        self.reason_label.setText(snap.reason)
        self.reason_label.setVisible(bool(snap.reason))
        self.done_btn.setText(snap.done_label)
        self.more_time_btn.setText(snap.more_time_label)
        self.minimize_btn.setToolTip(snap.minimize_tip)
        self.expand_btn.setToolTip(snap.expand_tip)
        self.progress_bar.setValue(snap.remaining_pct)

    def _clamp_to_screen(self, pos: QPoint, w: int | None = None, h: int | None = None) -> QPoint:
        screen = QGuiApplication.primaryScreen()
        if screen is None:
            return pos
        avail = screen.availableGeometry()
        win_w = self.width() if w is None else w
        win_h = self.height() if h is None else h
        max_x = max(avail.left(), avail.right() - win_w + 1)
        max_y = max(avail.top(), avail.bottom() - win_h + 1)
        return QPoint(min(max(pos.x(), avail.left()), max_x), min(max(pos.y(), avail.top()), max_y))

    def _sync_size(self) -> tuple[int, int]:
        layout = self.layout()
        if layout is not None:
            layout.activate()
        hint = self.sizeHint()
        w = max(self.minimumWidth(), hint.width())
        h = max(self.minimumHeight(), hint.height())
        self.resize(w, h)
        return w, h

    def _move_bottom_right(self) -> None:
        screen = QGuiApplication.primaryScreen()
        if screen is None:
            return
        avail = screen.availableGeometry()
        w, h = self._sync_size()
        margin = 16
        target = QPoint(avail.right() - w - margin, avail.bottom() - h - margin)
        self.move(self._clamp_to_screen(target, w, h))

    def set_minimized(self, minimized: bool) -> None:
        """Toggle between the full card and a compact countdown pill with an expand arrow."""
        anchor = self.geometry().bottomRight()
        self.is_minimized = minimized
        self.expanded_panel.setVisible(not minimized)
        self.compact_panel.setVisible(minimized)
        self.setMinimumWidth(0 if minimized else 360)
        w, h = self._sync_size()
        new_pos = QPoint(anchor.x() - w + 1, anchor.y() - h + 1)
        self.move(self._clamp_to_screen(new_pos, w, h))

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag_offset = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
            self.setCursor(Qt.CursorShape.ClosedHandCursor)
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        if self._drag_offset is not None and event.buttons() & Qt.MouseButton.LeftButton:
            target = event.globalPosition().toPoint() - self._drag_offset
            self.move(self._clamp_to_screen(target))
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._drag_offset is not None:
            self._drag_offset = None
            self.unsetCursor()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def start(self, msg: ipc.GraceStart) -> None:
        """Open (or update) the grace window in expanded mode and start the 1 s countdown."""
        self._apply(self.presenter.start(msg))
        self.is_minimized = False
        self.expanded_panel.show()
        self.compact_panel.hide()
        self.setMinimumWidth(360)
        self._move_bottom_right()
        self.show()
        self.raise_()
        if msg.seconds > 0:
            self.timer.start()
        else:
            self.timer.stop()

    def _on_tick(self) -> None:
        snap = self.presenter.tick()
        self._apply(snap)
        if snap.remaining_sec <= 0:
            self.timer.stop()

    def _on_done(self) -> None:
        """Only reports the click: TrayApp folds the card, the countdown goes on (T-127 Q1)."""
        self.done_clicked.emit()

    def apply_theme(self, dark: bool) -> None:
        """Apply Light or Dark warm palette to GraceWindow."""
        p = theme.palette(dark)
        theme.apply_stylesheet(self, _build_grace_stylesheet(p))
        self.icon_label.setPixmap(icons.render_pixmap("hourglass", 20, p.AMBER_ACCENT))
        self.compact_icon.setPixmap(icons.render_pixmap("hourglass", 16, p.AMBER_ACCENT))

    def retranslate(self) -> None:
        """Update all texts in the active locale without resetting the countdown."""
        self._apply(self.presenter.snapshot())

    def dismiss(self) -> None:
        """Stop the timer and hide the card without touching lock/quota state."""
        self.timer.stop()
        self.presenter.stop()
        self.hide()
