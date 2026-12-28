"""'My parents' rules' inline tab view — calm NT5/NT4 read-only summary inside TrayPopup.

Owner: SV-UI · Task: T-115, T-073
"""

from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt, QTimer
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
from tray.windows.rules_presenter import CategoryRuleRow, ItemRuleRow, RulesSnapshot, ScheduleDayRow


def _build_rules_stylesheet(p: theme.Palette) -> str:
    return f"""
QWidget {{ font-family: {theme.FONT_SANS}; }}
QPushButton#backBtn {{
    background-color: {p.TONAL};
    color: {p.INK};
    border: none;
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 9pt;
    font-weight: 600;
}}
QPushButton#backBtn:hover {{ background-color: {p.TONAL_HOVER}; }}
QLabel#rulesTitle {{ font-size: 11pt; font-weight: 700; color: {p.INK}; }}
QLabel#rulesMeta {{ font-size: 8.5pt; color: {p.MUTED}; }}
QLabel#emptyLabel {{ font-size: 9.5pt; color: {p.MUTED}; padding: 6px 2px; }}
QScrollArea#rulesScroll {{ border: none; background: transparent; }}
QWidget#rulesScrollContent {{ background: transparent; }}
QFrame#rulesSection {{
    background-color: {p.SURFACE_ALT};
    border: none;
    border-radius: 7px;
}}
QLabel#sectionHeading {{ font-size: 9.5pt; font-weight: 700; color: {p.INK}; }}
QLabel#ruleText {{ font-size: 9pt; color: {p.INK}; }}
QLabel#ruleMono {{ font-family: {theme.FONT_MONO}; font-size: 8.5pt; color: {p.INK}; }}
QLabel#ruleMuted {{ font-size: 8.5pt; color: {p.MUTED}; }}
QLabel#verdictBadge {{
    border: none;
    border-radius: 5px;
    padding: 2px 7px;
    font-size: 8pt;
    font-weight: 600;
}}
QLabel#verdictBadge[verdict="allow"] {{ background-color: {p.SUCCESS_BG}; color: {p.SUCCESS_TEXT}; }}
QLabel#verdictBadge[verdict="limit"] {{ background-color: {p.WARN_BG}; color: {p.WARN_TEXT}; }}
QLabel#verdictBadge[verdict="block"] {{ background-color: {p.DANGER_BG}; color: {p.DANGER_TEXT}; }}
"""


_RULES_STYLESHEET = _build_rules_stylesheet(theme.LIGHT_PALETTE)


def _plain(text: str, obj_name: str, parent: QWidget, *, wrap: bool = True) -> QLabel:
    lbl = QLabel(text, parent)
    lbl.setObjectName(obj_name)
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setWordWrap(wrap)
    return lbl


def _verdict_badge(code: str, label: str, parent: QWidget) -> QLabel:
    badge = _plain(label, "verdictBadge", parent, wrap=False)
    badge.setProperty("verdict", code)
    return badge


def _make_section(heading: str, parent: QWidget) -> tuple[QFrame, QVBoxLayout]:
    box = QFrame(parent)
    box.setObjectName("rulesSection")
    col = QVBoxLayout(box)
    col.setContentsMargins(10, 8, 10, 8)
    col.setSpacing(5)
    col.addWidget(_plain(heading, "sectionHeading", box))
    return box, col


def _build_quota_section(snap: RulesSnapshot, parent: QWidget) -> QFrame:
    box, col = _make_section(snap.quota_heading, parent)
    col.addWidget(_plain(snap.weekday_quota_text, "ruleText", box))
    col.addWidget(_plain(snap.weekend_quota_text, "ruleText", box))
    return box


def _build_schedule_section(heading: str, rows: tuple[ScheduleDayRow, ...], parent: QWidget) -> QFrame:
    box, col = _make_section(heading, parent)
    for row in rows:
        line = QHBoxLayout()
        line.setSpacing(8)
        line.addWidget(_plain(row.day_label, "ruleText", box, wrap=False))
        line.addStretch()
        line.addWidget(_plain(row.hours_text, "ruleMono", box, wrap=False))
        col.addLayout(line)
    return box


def _build_categories_section(
    heading: str,
    rows: tuple[CategoryRuleRow, ...],
    icon_color: str,
    icon_refs: list[tuple[QLabel, str]],
    parent: QWidget,
) -> QFrame:
    box, col = _make_section(heading, parent)
    for row in rows:
        line = QHBoxLayout()
        line.setSpacing(6)
        ic = QLabel("", box)
        ic.setTextFormat(Qt.TextFormat.PlainText)
        ic.setFixedSize(16, 16)
        ic.setPixmap(icons.render_pixmap(row.icon_glyph, 14, icon_color))
        icon_refs.append((ic, row.icon_glyph))
        line.addWidget(ic)
        line.addWidget(_plain(row.label, "ruleText", box, wrap=False))
        line.addStretch()
        line.addWidget(_verdict_badge(row.verdict_code, row.verdict_label, box))
        col.addLayout(line)
        if row.verdict_code != "block":
            col.addWidget(_plain(f"     {row.budget_text}", "ruleMuted", box))
    return box


def _build_safesearch_section(heading: str, value: str, parent: QWidget) -> QFrame:
    box, col = _make_section(heading, parent)
    col.addWidget(_plain(value, "ruleText", box))
    return box


def _build_items_section(
    heading: str,
    rows: tuple[ItemRuleRow, ...],
    hidden_text: str,
    empty_text: str,
    parent: QWidget,
) -> QFrame:
    box, col = _make_section(heading, parent)
    if not rows and not hidden_text:
        col.addWidget(_plain(empty_text, "ruleMuted", box))
        return box
    for row in rows:
        line = QHBoxLayout()
        line.setSpacing(6)
        line.addWidget(_plain(row.subject, "ruleMono", box), 1)
        line.addWidget(_verdict_badge(row.verdict_code, row.verdict_label, box))
        col.addLayout(line)
        col.addWidget(_plain(row.category_label, "ruleMuted", box))
    if hidden_text:
        col.addWidget(_plain(hidden_text, "ruleMuted", box))
    return box


class RulesView(QWidget):
    """Inline 'My parents' rules' tab inside TrayPopup. Owner: SV-UI · Task: T-115, T-073"""

    def __init__(self, on_back: Callable[[], object], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._on_back = on_back
        self._dark = False
        self._category_icons: list[tuple[QLabel, str]] = []
        self.setStyleSheet(_RULES_STYLESHEET)
        self.section_widgets: list[QFrame] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(6)
        self._build_header(root)

        self.meta_label = _plain("", "rulesMeta", self)
        self.meta_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        root.addWidget(self.meta_label)

        self.empty_label = _plain("", "emptyLabel", self)
        self.empty_label.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        root.addWidget(self.empty_label)

        self._build_scroll(root)

    def _build_header(self, root: QVBoxLayout) -> None:
        row = QHBoxLayout()
        row.setSpacing(8)
        self.back_btn = QPushButton("", self)
        self.back_btn.setObjectName("backBtn")
        self.back_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.back_btn.clicked.connect(lambda: self._on_back())
        self.title_label = _plain("", "rulesTitle", self, wrap=False)
        row.addWidget(self.back_btn)
        row.addWidget(self.title_label, 1)
        root.addLayout(row)

    def _build_scroll(self, root: QVBoxLayout) -> None:
        self.scroll = QScrollArea(self)
        self.scroll.setObjectName("rulesScroll")
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll.setMinimumHeight(260)
        self.scroll.setMaximumHeight(360)

        self._content = QWidget(self.scroll)
        self._content.setObjectName("rulesScrollContent")
        self._sections_layout = QVBoxLayout(self._content)
        self._sections_layout.setContentsMargins(0, 0, 2, 0)
        self._sections_layout.setSpacing(6)
        self._sections_layout.addStretch()

        self.scroll.setWidget(self._content)
        root.addWidget(self.scroll, 1)

    def _clear_sections(self) -> None:
        self._category_icons.clear()
        for box in self.section_widgets:
            self._sections_layout.removeWidget(box)
            box.setParent(None)
            box.deleteLater()
        self.section_widgets.clear()

    def apply_theme(self, dark: bool) -> None:
        """Apply Light or Dark solid tonal palette to RulesView and its category icons."""
        self._dark = dark
        p = theme.palette(dark)
        theme.apply_stylesheet(self, _build_rules_stylesheet(p))
        for lbl, icon_name in self._category_icons:
            lbl.setPixmap(icons.render_pixmap(icon_name, 14, p.PRIMARY_TEXT))

    def refresh(self, snap: RulesSnapshot) -> None:
        """Render the latest translated RulesSnapshot."""
        scroll_pos = self.scroll.verticalScrollBar().value()
        p = theme.palette(self._dark)
        self.back_btn.setText(f"← {snap.back_label}")
        self.title_label.setText(snap.title)
        self.meta_label.setText(snap.meta_text)
        self.meta_label.setVisible(bool(snap.meta_text))
        self.empty_label.setText(snap.empty_text)
        self.empty_label.setVisible(not snap.has_rules)
        self.scroll.setVisible(snap.has_rules)

        self._clear_sections()
        if snap.has_rules:
            sections: list[QFrame] = [_build_quota_section(snap, self._content)]
            if snap.schedule_rows:
                sections.append(_build_schedule_section(snap.schedule_heading, snap.schedule_rows, self._content))
            sections.append(
                _build_categories_section(
                    snap.categories_heading,
                    snap.category_rows,
                    p.PRIMARY_TEXT,
                    self._category_icons,
                    self._content,
                )
            )
            sections.append(_build_safesearch_section(snap.safesearch_heading, snap.safesearch_value, self._content))
            sections.append(
                _build_items_section(
                    snap.sites_heading, snap.site_rows, snap.sites_hidden_text, snap.items_empty_text, self._content
                )
            )
            sections.append(
                _build_items_section(
                    snap.apps_heading, snap.app_rows, snap.apps_hidden_text, snap.items_empty_text, self._content
                )
            )
            for idx, box in enumerate(sections):
                self.section_widgets.append(box)
                self._sections_layout.insertWidget(idx, box)
        QTimer.singleShot(0, lambda pos=scroll_pos: self.scroll.verticalScrollBar().setValue(pos))


RulesWindow = RulesView
