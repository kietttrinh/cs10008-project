"""'What my parents changed' inline tab view — calm NT5 rule-change log with inline details.

Owner: SV-UI · Task: T-077
"""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from tray import icons, theme
from tray.windows.changes_presenter import ChangeGroup, ChangesSnapshot

_CHANGES_STYLESHEET = f"""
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
QLabel#changesTitle {{ font-size: 11pt; font-weight: 700; color: {theme.INK}; }}
QLabel#localNote {{ font-size: 8.5pt; color: {theme.MUTED}; }}
QLabel#emptyLabel {{ font-size: 9.5pt; color: {theme.MUTED}; padding: 6px 2px; }}
QScrollArea#changesScroll {{ border: none; background: transparent; }}
QWidget#changesScrollContent {{ background: transparent; }}
QFrame#changeRow {{
    background-color: {theme.SURFACE_ALT};
    border: 1px solid {theme.BORDER_SOFT};
    border-radius: 5px;
}}
QFrame#changeRow:hover {{ border-color: {theme.SKY}; }}
QLabel#changeIcon {{ padding-top: 1px; }}
QLabel#changeSummary {{ font-size: 9.5pt; font-weight: 600; color: {theme.INK}; }}
QLabel#changeMeta {{ font-family: {theme.FONT_MONO}; font-size: 8pt; color: {theme.MUTED}; }}
QPushButton#expandBtn {{
    background: transparent;
    border: none;
    color: {theme.MUTED};
    font-size: 10pt;
    font-weight: 700;
    padding: 2px 4px;
}}
QPushButton#expandBtn:hover {{ color: {theme.PRIMARY_DARK}; }}
QFrame#detailPanel {{
    background-color: {theme.SURFACE};
    border-top: 1px solid {theme.BORDER_SOFT};
    border-bottom-left-radius: 4px;
    border-bottom-right-radius: 4px;
}}
QLabel#detailItem {{ font-size: 9pt; color: {theme.INK}; }}
QLabel#detailMeta {{ font-size: 8.5pt; color: {theme.MUTED}; }}
"""


class ChangeRowCard(QFrame):
    """Expandable rule-change card (single or grouped batch) inside ChangesView. Owner: SV-UI · Task: T-077"""

    def __init__(
        self,
        group: ChangeGroup,
        *,
        expanded: bool,
        expand_label: str,
        collapse_label: str,
        on_toggle: Callable[[str, bool], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.group_key = group.group_key
        self._expanded = expanded
        self._expand_label = expand_label
        self._collapse_label = collapse_label
        self._on_toggle = on_toggle
        self.detail_labels: list[QLabel] = []

        self.setObjectName("changeRow")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self._build_header(root, group)
        self._build_details(root, group)
        self._sync_expanded()

    def _build_header(self, root: QVBoxLayout, group: ChangeGroup) -> None:
        header = QWidget(self)
        row = QHBoxLayout(header)
        row.setContentsMargins(10, 8, 8, 8)
        row.setSpacing(8)

        self.icon_label = QLabel("", header)
        self.icon_label.setObjectName("changeIcon")
        self.icon_label.setTextFormat(Qt.TextFormat.PlainText)
        self.icon_label.setFixedSize(18, 18)
        self.icon_label.setPixmap(icons.render_pixmap(group.icon_glyph, 16, theme.PRIMARY_DARK))
        self.icon_label.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter)
        row.addWidget(self.icon_label)

        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(3)

        self.summary_label = QLabel(group.title_text, header)
        self.summary_label.setObjectName("changeSummary")
        self.summary_label.setTextFormat(Qt.TextFormat.PlainText)
        self.summary_label.setWordWrap(True)

        self.meta_label = QLabel(f"{group.actor_text} · {group.time_text}", header)
        self.meta_label.setObjectName("changeMeta")
        self.meta_label.setTextFormat(Qt.TextFormat.PlainText)
        self.meta_label.setWordWrap(True)

        text_col.addWidget(self.summary_label)
        text_col.addWidget(self.meta_label)
        row.addLayout(text_col, 1)

        self.toggle_btn = QPushButton("▸", header)
        self.toggle_btn.setObjectName("expandBtn")
        self.toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_btn.setFixedWidth(24)
        self.toggle_btn.clicked.connect(self.toggle)
        row.addWidget(self.toggle_btn, 0, Qt.AlignmentFlag.AlignTop)

        root.addWidget(header)

    def _add_detail_label(self, layout: QVBoxLayout, text: str, obj_name: str) -> None:
        lbl = QLabel(text, self.detail_panel)
        lbl.setObjectName(obj_name)
        lbl.setTextFormat(Qt.TextFormat.PlainText)
        lbl.setWordWrap(True)
        layout.addWidget(lbl)
        self.detail_labels.append(lbl)

    def _build_details(self, root: QVBoxLayout, group: ChangeGroup) -> None:
        self.detail_panel = QFrame(self)
        self.detail_panel.setObjectName("detailPanel")
        col = QVBoxLayout(self.detail_panel)
        col.setContentsMargins(12, 8, 10, 8)
        col.setSpacing(4)

        if len(group.items) > 1:
            for item in group.items:
                item_row = QHBoxLayout()
                item_row.setContentsMargins(0, 0, 0, 0)
                item_row.setSpacing(6)
                ic = QLabel("", self.detail_panel)
                ic.setTextFormat(Qt.TextFormat.PlainText)
                ic.setFixedSize(14, 14)
                ic.setPixmap(icons.render_pixmap(item.icon_glyph, 14, theme.PRIMARY_DARK))
                lbl = QLabel(item.summary_text, self.detail_panel)
                lbl.setObjectName("detailItem")
                lbl.setTextFormat(Qt.TextFormat.PlainText)
                lbl.setWordWrap(True)
                item_row.addWidget(ic, 0, Qt.AlignmentFlag.AlignTop)
                item_row.addWidget(lbl, 1)
                col.addLayout(item_row)
                self.detail_labels.append(lbl)
                for line in item.detail_lines:
                    self._add_detail_label(col, f"   {line}", "detailMeta")

        for line in group.detail_lines:
            self._add_detail_label(col, line, "detailMeta")

        root.addWidget(self.detail_panel)

    def _sync_expanded(self) -> None:
        self.detail_panel.setVisible(self._expanded)
        self.toggle_btn.setText("▾" if self._expanded else "▸")
        label = self._collapse_label if self._expanded else self._expand_label
        self.toggle_btn.setToolTip(label)
        self.toggle_btn.setAccessibleName(label)

    def toggle(self) -> None:
        self._expanded = not self._expanded
        self._sync_expanded()
        self._on_toggle(self.group_key, self._expanded)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.toggle()
        super().mouseReleaseEvent(event)


class ChangesView(QWidget):
    """Inline 'What my parents changed' tab inside TrayPopup. Owner: SV-UI · Task: T-077"""

    def __init__(self, on_back: Callable[[], object], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._on_back = on_back
        self.setStyleSheet(_CHANGES_STYLESHEET)
        self.row_widgets: list[ChangeRowCard] = []
        self._expanded_keys: set[str] = set()

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(6)
        self._build_header(root)

        self.local_note_label = QLabel("", self)
        self.local_note_label.setObjectName("localNote")
        self.local_note_label.setTextFormat(Qt.TextFormat.PlainText)
        self.local_note_label.setWordWrap(True)
        self.local_note_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        root.addWidget(self.local_note_label)

        self.empty_label = QLabel("", self)
        self.empty_label.setObjectName("emptyLabel")
        self.empty_label.setTextFormat(Qt.TextFormat.PlainText)
        self.empty_label.setWordWrap(True)
        self.empty_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        root.addWidget(self.empty_label)

        self._build_list(root)

    def _build_header(self, root: QVBoxLayout) -> None:
        row = QHBoxLayout()
        row.setSpacing(8)
        self.back_btn = QPushButton("", self)
        self.back_btn.setObjectName("backBtn")
        self.back_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.back_btn.clicked.connect(lambda: self._on_back())
        self.title_label = QLabel("", self)
        self.title_label.setObjectName("changesTitle")
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        row.addWidget(self.back_btn)
        row.addWidget(self.title_label, 1)
        root.addLayout(row)

    def _build_list(self, root: QVBoxLayout) -> None:
        self.scroll = QScrollArea(self)
        self.scroll.setObjectName("changesScroll")
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll.setMinimumHeight(260)
        self.scroll.setMaximumHeight(360)

        self._content = QWidget(self.scroll)
        self._content.setObjectName("changesScrollContent")
        self._rows_layout = QVBoxLayout(self._content)
        self._rows_layout.setContentsMargins(0, 0, 2, 0)
        self._rows_layout.setSpacing(6)
        self._rows_layout.addStretch()

        self.scroll.setWidget(self._content)
        root.addWidget(self.scroll, 1)

    def _on_card_toggled(self, group_key: str, expanded: bool) -> None:
        if expanded:
            self._expanded_keys.add(group_key)
        else:
            self._expanded_keys.discard(group_key)

    def _clear_rows(self) -> None:
        for card in self.row_widgets:
            self._rows_layout.removeWidget(card)
            card.setParent(None)
            card.deleteLater()
        self.row_widgets.clear()

    def refresh(self, snap: ChangesSnapshot) -> None:
        """Render the latest translated ChangesSnapshot."""
        scroll_pos = self.scroll.verticalScrollBar().value()
        self.back_btn.setText(f"← {snap.back_label}")
        self.title_label.setText(snap.title)
        self.local_note_label.setText(snap.local_note)
        self.empty_label.setText(snap.empty_text)
        self.empty_label.setVisible(not snap.has_items)
        self.scroll.setVisible(snap.has_items)

        valid_keys = {g.group_key for g in snap.groups}
        self._expanded_keys.intersection_update(valid_keys)

        self._clear_rows()
        for idx, group in enumerate(snap.groups):
            card = ChangeRowCard(
                group,
                expanded=group.group_key in self._expanded_keys,
                expand_label=snap.expand_label,
                collapse_label=snap.collapse_label,
                on_toggle=self._on_card_toggled,
                parent=self._content,
            )
            self.row_widgets.append(card)
            self._rows_layout.insertWidget(idx, card)
        QTimer.singleShot(0, lambda pos=scroll_pos: self.scroll.verticalScrollBar().setValue(pos))


ChangesWindow = ChangesView
