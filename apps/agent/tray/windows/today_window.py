"""'What I used today' inline tab view — 6 categories, positive copy, live VI/EN (F3.3).

Owner: SV-UI · Task: T-042
"""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from tray import icons, theme
from tray.windows.today_presenter import ALL_CATEGORIES, TodayCategoryRow, TodaySnapshot

_TODAY_STYLESHEET = f"""
QPushButton#backBtn {{
    background-color: {theme.SURFACE_ALT};
    color: {theme.INK};
    border: 1px solid {theme.BORDER};
    border-radius: 4px;
    padding: 5px 10px;
    font-size: 9pt;
    font-weight: 600;
}}
QPushButton#backBtn:hover {{ background-color: {theme.ICE_BG}; border-color: {theme.SKY}; }}
QLabel#todayTitle {{ font-size: 11pt; font-weight: 700; color: {theme.INK}; }}
QFrame#summaryCard {{
    background-color: {theme.SURFACE_ALT};
    border: 1px solid {theme.BORDER_SOFT};
    border-radius: 5px;
}}
QLabel#summaryText {{
    font-family: {theme.FONT_MONO};
    font-size: 10pt;
    font-weight: 700;
    color: {theme.INK};
}}
QLabel#remainingText {{ font-size: 9pt; color: {theme.MUTED}; }}
QLabel#emptyLabel {{ font-size: 9.5pt; color: {theme.MUTED}; padding: 4px 2px; }}
QScrollArea#catScroll {{ border: none; background: transparent; }}
QWidget#catScrollContent {{ background: transparent; }}
QFrame#catRow {{
    background-color: {theme.SURFACE_ALT};
    border: 1px solid {theme.BORDER_SOFT};
    border-radius: 5px;
}}
QLabel#catIcon {{ padding: 0; }}
QLabel#catName {{ font-size: 9.5pt; font-weight: 700; color: {theme.INK}; }}
QLabel#catNote {{
    background-color: {theme.SUCCESS_BG};
    color: {theme.SUCCESS_TEXT};
    border: 1px solid {theme.SUCCESS_BORDER};
    border-radius: 4px;
    padding: 1px 6px;
    font-size: 8pt;
    font-weight: 600;
}}
QLabel#catUsage {{
    font-family: {theme.FONT_MONO};
    font-size: 8.5pt;
    font-weight: 600;
    color: {theme.PRIMARY_DARK};
}}
QLabel#catSubjects {{ font-size: 8.5pt; color: {theme.MUTED}; }}
QProgressBar#todayBar {{
    background-color: {theme.BORDER_SOFT};
    border: none;
    border-radius: 2px;
    min-height: 6px;
    max-height: 6px;
}}
QProgressBar#todayBar::chunk {{ background-color: {theme.PRIMARY}; border-radius: 2px; }}
"""


class TodayRowCard(QFrame):
    """One category row inside TodayView. Owner: SV-UI · Task: T-042"""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("catRow")
        col = QVBoxLayout(self)
        col.setContentsMargins(10, 8, 10, 8)
        col.setSpacing(4)

        top = QHBoxLayout()
        top.setSpacing(6)
        self.icon_label = QLabel("", self)
        self.icon_label.setObjectName("catIcon")
        self.icon_label.setFixedSize(16, 16)
        self.name_label = QLabel("", self)
        self.name_label.setObjectName("catName")
        self.name_label.setTextFormat(Qt.TextFormat.PlainText)
        self.note_label = QLabel("", self)
        self.note_label.setObjectName("catNote")
        self.note_label.setTextFormat(Qt.TextFormat.PlainText)
        top.addWidget(self.icon_label)
        top.addWidget(self.name_label)
        top.addWidget(self.note_label)
        top.addStretch()
        self.usage_label = QLabel("", self)
        self.usage_label.setObjectName("catUsage")
        self.usage_label.setTextFormat(Qt.TextFormat.PlainText)
        top.addWidget(self.usage_label)
        col.addLayout(top)

        self.subjects_label = QLabel("", self)
        self.subjects_label.setObjectName("catSubjects")
        self.subjects_label.setTextFormat(Qt.TextFormat.PlainText)
        self.subjects_label.setWordWrap(True)
        col.addWidget(self.subjects_label)

        self.bar = QProgressBar(self)
        self.bar.setObjectName("todayBar")
        self.bar.setRange(0, 100)
        self.bar.setTextVisible(False)
        col.addWidget(self.bar)

    def apply(self, row: TodayCategoryRow) -> None:
        self.icon_label.setPixmap(icons.render_pixmap(row.icon_glyph, 16, theme.PRIMARY_DARK))
        self.name_label.setText(row.label)
        self.note_label.setText(row.note_text)
        self.note_label.setVisible(bool(row.note_text))
        self.usage_label.setText(row.usage_text)
        self.subjects_label.setText(row.subjects_text)
        self.subjects_label.setVisible(bool(row.subjects_text))
        self.bar.setVisible(row.show_bar)
        self.bar.setValue(row.progress_pct)


class TodayView(QWidget):
    """Inline 'What I used today' tab inside TrayPopup. Owner: SV-UI · Task: T-042"""

    def __init__(self, on_back: Callable[[], object], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._on_back = on_back
        self.setStyleSheet(_TODAY_STYLESHEET)
        self.row_widgets: dict[str, TodayRowCard] = {}

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(8)
        self._build_header(root)
        self._build_summary(root)

        self.empty_label = QLabel("", self)
        self.empty_label.setObjectName("emptyLabel")
        self.empty_label.setWordWrap(True)
        root.addWidget(self.empty_label)

        self._build_category_list(root)

    def _build_header(self, root: QVBoxLayout) -> None:
        row = QHBoxLayout()
        row.setSpacing(8)
        self.back_btn = QPushButton("", self)
        self.back_btn.setObjectName("backBtn")
        self.back_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.back_btn.clicked.connect(lambda: self._on_back())
        self.title_label = QLabel("", self)
        self.title_label.setObjectName("todayTitle")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        row.addWidget(self.back_btn)
        row.addWidget(self.title_label, 1)
        root.addLayout(row)

    def _build_summary(self, root: QVBoxLayout) -> None:
        box = QFrame(self)
        box.setObjectName("summaryCard")
        col = QVBoxLayout(box)
        col.setContentsMargins(12, 10, 12, 10)
        col.setSpacing(6)
        self.summary_label = QLabel("", box)
        self.summary_label.setObjectName("summaryText")
        self.summary_label.setWordWrap(True)
        self.total_bar = QProgressBar(box)
        self.total_bar.setObjectName("todayBar")
        self.total_bar.setRange(0, 100)
        self.total_bar.setTextVisible(False)
        self.remaining_label = QLabel("", box)
        self.remaining_label.setObjectName("remainingText")
        col.addWidget(self.summary_label)
        col.addWidget(self.total_bar)
        col.addWidget(self.remaining_label)
        root.addWidget(box)

    def _build_category_list(self, root: QVBoxLayout) -> None:
        scroll = QScrollArea(self)
        scroll.setObjectName("catScroll")
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setMinimumHeight(250)
        scroll.setMaximumHeight(320)

        content = QWidget(scroll)
        content.setObjectName("catScrollContent")
        self._rows_layout = QVBoxLayout(content)
        self._rows_layout.setContentsMargins(0, 0, 2, 0)
        self._rows_layout.setSpacing(6)

        for cat in ALL_CATEGORIES:
            card = TodayRowCard(content)
            self.row_widgets[cat] = card
            self._rows_layout.addWidget(card)
        self._rows_layout.addStretch()

        scroll.setWidget(content)
        root.addWidget(scroll, 1)

    def refresh(self, snap: TodaySnapshot) -> None:
        """Render the latest translated TodaySnapshot."""
        self.back_btn.setText(f"← {snap.back_label}")
        self.title_label.setText(snap.title)
        self.summary_label.setText(snap.summary_text)
        self.remaining_label.setText(snap.remaining_text)
        self.remaining_label.setVisible(bool(snap.remaining_text))
        self.total_bar.setValue(snap.used_pct)
        self.empty_label.setText(snap.empty_text)
        self.empty_label.setVisible(not snap.has_items)

        visible_cats = {row.category for row in snap.rows}
        for cat, card in self.row_widgets.items():
            card.setVisible(cat in visible_cats)
        for idx, row in enumerate(snap.rows):
            card = self.row_widgets[row.category]
            card.apply(row)
            self._rows_layout.insertWidget(idx, card)


TodayWindow = TodayView
