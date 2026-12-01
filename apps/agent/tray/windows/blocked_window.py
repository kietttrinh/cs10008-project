"""BlockedWindow: calm, draggable NT4 block-reason card for blocked domains and apps.

Owner: SV-UI · Task: T-035
"""

from __future__ import annotations

from ogk_core.protocol import ipc
from PySide6.QtCore import QPoint, Qt, Signal
from PySide6.QtGui import QGuiApplication, QMouseEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tray.windows.blocked_presenter import BlockedPresenter, BlockedSnapshot

_STYLESHEET = """
QFrame#card {
    background-color: #FFFFFF;
    border: 2px solid #2563EB;
    border-radius: 14px;
    font-family: "Segoe UI", sans-serif;
}
QLabel#iconLabel { font-size: 16pt; }
QLabel#titleLabel { font-size: 12.5pt; font-weight: 700; color: #0F172A; }
QLabel#categoryPill {
    background-color: #EFF6FF;
    color: #1E40AF;
    border: 1px solid #BFDBFE;
    border-radius: 9px;
    padding: 3px 10px;
    font-size: 9pt;
    font-weight: 600;
}
QLabel#bodyLabel {
    background-color: #F8FAFC;
    color: #334155;
    border: 1px solid #E2E8F0;
    border-radius: 9px;
    padding: 10px 12px;
    font-size: 10pt;
}
QPushButton#closeXBtn {
    background-color: #F1F5F9;
    color: #475569;
    border: 1px solid #E2E8F0;
    border-radius: 8px;
    font-size: 10pt;
    font-weight: 700;
    min-width: 30px;
    max-width: 30px;
    min-height: 30px;
    max-height: 30px;
}
QPushButton#closeXBtn:hover { background-color: #E2E8F0; }
QPushButton#wrongBlockBtn {
    background-color: #2563EB;
    color: #FFFFFF;
    border: none;
    border-radius: 9px;
    padding: 10px 14px;
    font-size: 10pt;
    font-weight: 600;
    min-height: 42px;
}
QPushButton#wrongBlockBtn:hover { background-color: #1D4ED8; }
QPushButton#secondaryBtn {
    background-color: #F1F5F9;
    color: #0F172A;
    border: 1px solid #CBD5E1;
    border-radius: 9px;
    padding: 10px 14px;
    font-size: 10pt;
    font-weight: 600;
    min-height: 42px;
}
QPushButton#secondaryBtn:hover { background-color: #E2E8F0; }
"""


class BlockedWindow(QWidget):
    """Display-only NT4 explanation card; never unblocks or edits rules. Owner: SV-UI · Task: T-035"""

    wrong_block_clicked = Signal()
    more_time_clicked = Signal()

    def __init__(self, presenter: BlockedPresenter, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.presenter = presenter
        self._drag_offset: QPoint | None = None
        self.setWindowFlags(Qt.WindowType.WindowStaysOnTopHint | Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self.setMinimumWidth(380)
        self.setStyleSheet(_STYLESHEET)
        self._build_ui()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(6, 6, 6, 6)

        card = QFrame(self)
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        self._build_header(card, layout)
        self._build_body(card, layout)
        self._build_buttons(card, layout)
        outer.addWidget(card)

    def _build_header(self, card: QFrame, layout: QVBoxLayout) -> None:
        header = QHBoxLayout()
        header.setSpacing(8)
        self.icon_label = QLabel("🌐", card)
        self.icon_label.setObjectName("iconLabel")
        self.title_label = QLabel("", card)
        self.title_label.setObjectName("titleLabel")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setWordWrap(True)
        self.close_x_btn = QPushButton("✕", card)
        self.close_x_btn.setObjectName("closeXBtn")
        self.close_x_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_x_btn.clicked.connect(self.dismiss)
        header.addWidget(self.icon_label)
        header.addWidget(self.title_label, 1)
        header.addWidget(self.close_x_btn)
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
        row.setSpacing(8)
        self.more_time_btn = QPushButton("", card)
        self.more_time_btn.setObjectName("secondaryBtn")
        self.more_time_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.more_time_btn.clicked.connect(self._on_more_time)
        self.close_btn = QPushButton("", card)
        self.close_btn.setObjectName("secondaryBtn")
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
        self.close_x_btn.setToolTip(snap.close_label)

    def _clamp_to_screen(self, pos: QPoint) -> QPoint:
        screen = QGuiApplication.primaryScreen()
        if screen is None:
            return pos
        avail = screen.availableGeometry()
        max_x = max(avail.left(), avail.right() - self.width() + 1)
        max_y = max(avail.top(), avail.bottom() - self.height() + 1)
        return QPoint(min(max(pos.x(), avail.left()), max_x), min(max(pos.y(), avail.top()), max_y))

    def _move_bottom_right(self) -> None:
        screen = QGuiApplication.primaryScreen()
        if screen is None:
            return
        avail = screen.availableGeometry()
        self.adjustSize()
        margin = 16
        target = QPoint(avail.right() - self.width() - margin, avail.bottom() - self.height() - margin)
        self.move(self._clamp_to_screen(target))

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

    def open_decision(self, msg: ipc.ShowBlocked) -> None:
        """Display the translated block reason and raise the card."""
        self._apply(self.presenter.show(msg))
        self._move_bottom_right()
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
        """Hide the card without modifying any block rules."""
        self.hide()
