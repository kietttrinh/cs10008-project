"""BlockedWindow: centered NT4 block-reason card with a dimmed full-screen backdrop.

Owner: SV-UI · Task: T-035
"""

from __future__ import annotations

from ogk_core.protocol import ipc
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QCursor, QGuiApplication, QKeyEvent, QPainter, QPaintEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray import icons, theme
from tray.windows.blocked_presenter import BlockedPresenter, BlockedSnapshot

_BACKDROP_COLOR = QColor(11, 22, 32, 195)


def _build_blocked_stylesheet(p: theme.Palette) -> str:
    dark = p is theme.DARK_PALETTE
    pill_bg, pill_fg = ("#1F4A6D", "#BEE4FD") if dark else (p.TONAL, p.PRIMARY_TEXT)
    body_bg, body_fg = (p.TONAL, "#F2F7FB") if dark else (p.SURFACE_ALT, p.INK)
    return f"""
QWidget {{ font-family: {theme.FONT_SANS}; }}
QFrame#card {{
    background-color: {p.SURFACE};
    border: 1px solid {p.BORDER_SOFT};
    border-radius: 8px;
}}
QLabel#iconLabel {{ padding: 2px; }}
QLabel#titleLabel {{ font-size: 13.5pt; font-weight: 700; color: {p.INK}; }}
QLabel#categoryPill {{
    background-color: {pill_bg};
    color: {pill_fg};
    border: none;
    border-radius: 5px;
    padding: 3px 10px;
    font-family: {theme.FONT_MONO};
    font-size: 9pt;
    font-weight: 600;
}}
QLabel#bodyLabel {{
    background-color: {body_bg};
    color: {body_fg};
    border: none;
    border-radius: 6px;
    padding: 12px 14px;
    font-size: 10pt;
}}
QPushButton#wrongBlockBtn {{
    background-color: {p.PRIMARY};
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 10px 16px;
    font-size: 10pt;
    font-weight: 600;
    min-height: 42px;
}}
QPushButton#wrongBlockBtn:hover {{ background-color: {p.PRIMARY_DARK}; }}
QPushButton#closeBtn {{
    background-color: {p.TONAL};
    color: {p.INK};
    border: none;
    border-radius: 6px;
    padding: 10px 16px;
    font-size: 10pt;
    font-weight: 600;
    min-height: 42px;
}}
QPushButton#closeBtn:hover {{ background-color: {p.TONAL_HOVER}; }}
"""


_STYLESHEET = _build_blocked_stylesheet(theme.LIGHT_PALETTE)


class BlockedWindow(QWidget):
    """Display-only NT4 explanation modal with dimmed backdrop; never unblocks. Owner: SV-UI · Task: T-035"""

    wrong_block_clicked = Signal(str)

    def __init__(self, presenter: BlockedPresenter, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.presenter = presenter
        self._dark = False
        self._last_icon_name = "globe"
        self.setWindowFlags(
            Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.NoDropShadowWindowHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setStyleSheet(_STYLESHEET)
        self._build_ui()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 24, 24, 24)
        outer.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.card = QFrame(self)
        self.card.setObjectName("card")
        self.card.setMinimumWidth(460)
        self.card.setMaximumWidth(540)
        layout = QVBoxLayout(self.card)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(14)

        self._build_header(self.card, layout)
        self._build_body(self.card, layout)
        self._build_buttons(self.card, layout)
        outer.addWidget(self.card, 0, Qt.AlignmentFlag.AlignCenter)

    def _build_header(self, card: QFrame, layout: QVBoxLayout) -> None:
        header = QHBoxLayout()
        header.setSpacing(10)
        self.icon_label = QLabel("", card)
        self.icon_label.setObjectName("iconLabel")
        self.icon_label.setFixedSize(28, 28)
        self.icon_label.setPixmap(icons.render_pixmap("globe", 24, theme.PRIMARY))
        self.title_label = QLabel("", card)
        self.title_label.setObjectName("titleLabel")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setWordWrap(True)
        header.addWidget(self.icon_label)
        header.addWidget(self.title_label, 1)
        layout.addLayout(header)

    def _build_body(self, card: QFrame, layout: QVBoxLayout) -> None:
        pill_row = QHBoxLayout()
        self.category_label = QLabel("", card)
        self.category_label.setObjectName("categoryPill")
        self.category_label.setTextFormat(Qt.TextFormat.PlainText)
        pill_row.addWidget(self.category_label)
        pill_row.addStretch(1)
        layout.addLayout(pill_row)

        self.body_label = QLabel("", card)
        self.body_label.setObjectName("bodyLabel")
        self.body_label.setTextFormat(Qt.TextFormat.PlainText)
        self.body_label.setWordWrap(True)
        layout.addWidget(self.body_label)

    def _build_buttons(self, card: QFrame, layout: QVBoxLayout) -> None:
        self.wrong_block_btn = QPushButton("", card)
        self.wrong_block_btn.setObjectName("wrongBlockBtn")
        self.wrong_block_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.wrong_block_btn.clicked.connect(self._on_wrong_block)
        layout.addWidget(self.wrong_block_btn)

        self.close_btn = QPushButton("", card)
        self.close_btn.setObjectName("closeBtn")
        self.close_btn.setDefault(True)
        self.close_btn.setAutoDefault(True)
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.dismiss)
        layout.addWidget(self.close_btn)

    def _apply(self, snap: BlockedSnapshot) -> None:
        self._last_icon_name = snap.icon_glyph
        self.icon_label.setPixmap(icons.render_pixmap(snap.icon_glyph, 24, theme.palette(self._dark).PRIMARY_TEXT))
        self.title_label.setText(snap.title)
        self.category_label.setText(snap.category_label)
        self.category_label.setVisible(bool(snap.category_label))
        self.body_label.setText(snap.body)
        self.wrong_block_btn.setText(snap.wrong_block_label)
        self.wrong_block_btn.setAccessibleName(snap.wrong_block_label)
        self.wrong_block_btn.setVisible(snap.can_appeal)
        self.close_btn.setText(snap.close_label)
        self.close_btn.setAccessibleName(snap.close_label)

    def _fit_screen(self) -> None:
        screen = QGuiApplication.screenAt(QCursor.pos()) or QGuiApplication.primaryScreen()
        if screen is None:
            return
        self.setGeometry(screen.geometry())

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.dismiss()
            event.accept()
            return
        super().keyPressEvent(event)

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.fillRect(self.rect(), _BACKDROP_COLOR)
        super().paintEvent(event)

    def open_decision(self, msg: ipc.ShowBlocked) -> None:
        """Display the centered block-reason card unless deduped within dedupe_sec."""
        snap = self.presenter.accept(msg)
        if snap is None:
            return
        self._apply(snap)
        self._fit_screen()
        self.show()
        self.raise_()
        self.activateWindow()
        self.close_btn.setFocus()

    def _on_wrong_block(self) -> None:
        subject = self.presenter.decision.subject if self.presenter.decision is not None else ""
        if not subject:
            return
        self.wrong_block_clicked.emit(subject)
        self.dismiss()

    def apply_theme(self, dark: bool) -> None:
        """Apply Light or Dark solid tonal palette to BlockedWindow."""
        self._dark = dark
        p = theme.palette(dark)
        theme.apply_stylesheet(self, _build_blocked_stylesheet(p))
        self.icon_label.setPixmap(icons.render_pixmap(self._last_icon_name, 24, p.PRIMARY_TEXT))

    def retranslate(self) -> None:
        """Update all texts in the active locale while keeping the current decision."""
        self._apply(self.presenter.snapshot())

    def dismiss(self) -> None:
        """Hide the modal without modifying any block rules."""
        self.hide()
