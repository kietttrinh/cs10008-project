"""BlockedWindow: centered NT4 block-reason card with a dimmed full-screen backdrop.

Owner: SV-UI · Task: T-035
"""

from __future__ import annotations

from ogk_core.protocol import ipc
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QGuiApplication, QPainter, QPaintEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray.windows.blocked_presenter import BlockedPresenter, BlockedSnapshot

_BACKDROP_COLOR = QColor(15, 23, 42, 185)

_STYLESHEET = """
QFrame#card {
    background-color: #FFFFFF;
    border: 2px solid #2563EB;
    border-radius: 16px;
    font-family: "Segoe UI", sans-serif;
}
QLabel#iconLabel { font-size: 20pt; }
QLabel#titleLabel { font-size: 14pt; font-weight: 700; color: #0F172A; }
QLabel#categoryPill {
    background-color: #EFF6FF;
    color: #1E40AF;
    border: 1px solid #BFDBFE;
    border-radius: 10px;
    padding: 4px 12px;
    font-size: 9.5pt;
    font-weight: 600;
}
QLabel#bodyLabel {
    background-color: #F8FAFC;
    color: #334155;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    padding: 12px 14px;
    font-size: 10.5pt;
}
QPushButton#wrongBlockBtn {
    background-color: #2563EB;
    color: #FFFFFF;
    border: none;
    border-radius: 10px;
    padding: 11px 16px;
    font-size: 10.5pt;
    font-weight: 600;
    min-height: 44px;
}
QPushButton#wrongBlockBtn:hover { background-color: #1D4ED8; }
QPushButton#secondaryBtn {
    background-color: #F1F5F9;
    color: #0F172A;
    border: 1px solid #CBD5E1;
    border-radius: 10px;
    padding: 11px 16px;
    font-size: 10.5pt;
    font-weight: 600;
    min-height: 44px;
}
QPushButton#secondaryBtn:hover { background-color: #E2E8F0; }
QPushButton#closeBtn {
    background-color: #EF4444;
    color: #FFFFFF;
    border: none;
    border-radius: 10px;
    padding: 11px 16px;
    font-size: 10.5pt;
    font-weight: 600;
    min-height: 44px;
}
QPushButton#closeBtn:hover { background-color: #DC2626; }
"""


class BlockedWindow(QWidget):
    """Display-only NT4 explanation modal with dimmed backdrop; never unblocks. Owner: SV-UI · Task: T-035"""

    wrong_block_clicked = Signal()
    more_time_clicked = Signal()

    def __init__(self, presenter: BlockedPresenter, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.presenter = presenter
        self.setWindowFlags(Qt.WindowType.WindowStaysOnTopHint | Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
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
        self.icon_label = QLabel("🌐", card)
        self.icon_label.setObjectName("iconLabel")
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

        row = QHBoxLayout()
        row.setSpacing(10)
        self.more_time_btn = QPushButton("", card)
        self.more_time_btn.setObjectName("secondaryBtn")
        self.more_time_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.more_time_btn.clicked.connect(self._on_more_time)
        self.close_btn = QPushButton("", card)
        self.close_btn.setObjectName("closeBtn")
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.clicked.connect(self.dismiss)
        row.addWidget(self.more_time_btn, 1)
        row.addWidget(self.close_btn, 1)
        layout.addLayout(row)

    def _apply(self, snap: BlockedSnapshot) -> None:
        self.icon_label.setText(snap.icon_glyph)
        self.title_label.setText(snap.title)
        self.category_label.setText(snap.category_label)
        self.category_label.setVisible(bool(snap.category_label))
        self.body_label.setText(snap.body)
        self.wrong_block_btn.setText(snap.wrong_block_label)
        self.more_time_btn.setText(snap.more_time_label)
        self.close_btn.setText(snap.close_label)

    def _fit_screen(self) -> None:
        screen = QGuiApplication.primaryScreen()
        if screen is None:
            return
        self.setGeometry(screen.geometry())

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.fillRect(self.rect(), _BACKDROP_COLOR)
        super().paintEvent(event)

    def open_decision(self, msg: ipc.ShowBlocked) -> None:
        """Display the centered block-reason card over a dimmed full-screen backdrop."""
        self._apply(self.presenter.show(msg))
        self._fit_screen()
        self.show()
        self.raise_()

    def _on_wrong_block(self) -> None:
        self.wrong_block_clicked.emit()
        self.dismiss()

    def _on_more_time(self) -> None:
        self.more_time_clicked.emit()
        self.dismiss()

    def retranslate(self) -> None:
        """Update all texts in the active locale while keeping the current decision."""
        self._apply(self.presenter.snapshot())

    def dismiss(self) -> None:
        """Hide the modal without modifying any block rules."""
        self.hide()
