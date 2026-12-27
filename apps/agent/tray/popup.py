"""TrayPopup: child-friendly JetBrains-Toolbox-style flyout card opened on tray left-click.

Owner: SV-UI · Task: T-016
"""

from __future__ import annotations

import time
from collections.abc import Callable

from PySide6.QtCore import QPoint, QRect, QRectF, QSize, Qt
from PySide6.QtGui import (
    QActionGroup,
    QColor,
    QCursor,
    QGuiApplication,
    QHideEvent,
    QIcon,
    QMouseEvent,
    QPainter,
    QPainterPath,
    QPaintEvent,
)
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMenu,
    QPushButton,
    QStackedWidget,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from tray import icons, theme
from tray.presenter import BarSegment, PopupSnapshot
from tray.windows.changes_presenter import ChangesSnapshot
from tray.windows.changes_window import ChangesView
from tray.windows.rules_presenter import RulesSnapshot
from tray.windows.rules_window import RulesView
from tray.windows.today_presenter import TodaySnapshot
from tray.windows.today_window import TodayView


def _build_popup_stylesheet(p: theme.Palette) -> str:
    dark = p is theme.DARK_PALETTE
    study_bg, study_fg = ("#1F4A6D", "#93D2FA") if dark else (p.TONAL, p.PRIMARY_TEXT)
    play_bg, play_fg = ("#523811", "#F5C77E") if dark else (p.WARN_BG, p.WARN_TEXT)
    other_bg, other_fg = ("#253E54", "#CFE0EE") if dark else (p.NEUTRAL_TONAL, p.MUTED)
    return f"""
QWidget {{ font-family: {theme.FONT_SANS}; }}
QFrame#card {{
    background-color: {p.SURFACE};
    border: 1px solid {p.BORDER_SOFT};
    border-radius: 8px;
}}
QLabel#titleLabel {{ font-size: 13pt; font-weight: 700; color: {p.INK}; }}
QFrame#phaseBadgeBox {{
    background-color: {p.NEUTRAL_TONAL};
    border: none;
    border-radius: 6px;
}}
QFrame#phaseBadgeBox[phase="ACTIVE"] {{ background-color: {p.SUCCESS_BG}; }}
QFrame#phaseBadgeBox[phase="WARNING"], QFrame#phaseBadgeBox[phase="GRACE"] {{ background-color: {p.WARN_BG}; }}
QFrame#phaseBadgeBox[phase="LOCKED"] {{ background-color: {p.DANGER_BG}; }}
QLabel#phasePill {{
    background-color: transparent;
    color: {p.MUTED};
    font-size: 8.5pt;
    font-weight: 600;
}}
QLabel#phasePill[phase="ACTIVE"] {{ color: {p.SUCCESS_TEXT}; }}
QLabel#phasePill[phase="WARNING"], QLabel#phasePill[phase="GRACE"] {{ color: {p.WARN_TEXT}; }}
QLabel#phasePill[phase="LOCKED"] {{ color: {p.DANGER_TEXT}; }}
QPushButton#themeBtn {{
    background-color: {p.SURFACE_ALT};
    border: none;
    border-radius: 6px;
    padding: 4px;
    min-width: 26px;
    max-width: 26px;
    min-height: 24px;
}}
QPushButton#themeBtn:hover {{ background-color: {p.TONAL}; }}
QMenu#themeMenu {{
    background-color: {p.SURFACE};
    color: {p.INK};
    border: 1px solid {p.BORDER_SOFT};
    border-radius: 6px;
    padding: 4px;
    font-family: {theme.FONT_SANS};
    font-size: 9pt;
}}
QMenu#themeMenu::item {{
    padding: 6px 12px;
    border-radius: 4px;
}}
QMenu#themeMenu::item:selected {{
    background-color: {p.TONAL};
    color: {p.INK};
}}
QPushButton#langPill {{
    background-color: {p.SURFACE_ALT};
    color: {p.MUTED};
    border: none;
    border-radius: 6px;
    padding: 4px 8px;
    font-family: {theme.FONT_MONO};
    font-size: 8.5pt;
    font-weight: 700;
}}
QPushButton#langPill:hover {{ background-color: {p.TONAL}; color: {p.INK}; }}
QPushButton#langPill:checked {{
    background-color: {p.PRIMARY};
    color: #FFFFFF;
}}
QFrame#heroCard {{
    background-color: {p.SURFACE_ALT};
    border: none;
    border-radius: 8px;
}}
QLabel#headlineLabel {{
    font-family: {theme.FONT_MONO};
    font-size: 13pt;
    font-weight: 700;
    color: {p.INK};
}}
QLabel#subtextLabel {{ font-size: 9pt; color: {p.MUTED}; }}
QLabel#legendStudy {{
    background-color: {study_bg};
    color: {study_fg};
    border: none;
    border-radius: 5px;
    padding: 3px 8px;
    font-family: {theme.FONT_MONO};
    font-size: 8pt;
    font-weight: 600;
}}
QLabel#legendPlay {{
    background-color: {play_bg};
    color: {play_fg};
    border: none;
    border-radius: 5px;
    padding: 3px 8px;
    font-family: {theme.FONT_MONO};
    font-size: 8pt;
    font-weight: 600;
}}
QLabel#legendOther {{
    background-color: {other_bg};
    color: {other_fg};
    border: none;
    border-radius: 5px;
    padding: 3px 8px;
    font-family: {theme.FONT_MONO};
    font-size: 8pt;
    font-weight: 600;
}}
QPushButton#primaryBtn {{
    background-color: {p.PRIMARY};
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 9px 12px;
    font-size: 9.5pt;
    font-weight: 600;
    text-align: left;
}}
QPushButton#primaryBtn:hover {{ background-color: {p.PRIMARY_DARK}; }}
QPushButton#secondaryBtn {{
    background-color: {p.TONAL};
    color: {p.INK};
    border: none;
    border-radius: 6px;
    padding: 9px 12px;
    font-size: 9.5pt;
    font-weight: 600;
    text-align: left;
}}
QPushButton#secondaryBtn:hover {{ background-color: {p.TONAL_HOVER}; }}
QPushButton#navRow {{
    background-color: transparent;
    color: {p.INK};
    border: none;
    border-radius: 6px;
    padding: 7px 10px;
    font-size: 9.5pt;
    font-weight: 500;
    text-align: left;
}}
QPushButton#navRow:hover {{ background-color: {p.SURFACE_ALT}; }}
QFrame#divider {{ background-color: {p.SURFACE_ALT}; max-height: 1px; }}
"""


_STYLESHEET = _build_popup_stylesheet(theme.LIGHT_PALETTE)
_THEME_ICONS = {"light": "sun", "dark": "moon", "system": "monitor"}


def _phase_icon_colors(p: theme.Palette) -> dict[str, str]:
    return {
        "IDLE": p.MUTED,
        "ACTIVE": p.SUCCESS_TEXT,
        "WARNING": p.WARN_TEXT,
        "GRACE": p.WARN_TEXT,
        "LOCKED": p.DANGER_TEXT,
        "SUSPENDED_NO_UI": p.MUTED,
    }


_VIEW_ICONS = {"today": "chart-column", "rules": "scroll-text", "changes": "bell"}
_REQ_ICONS = {"more_time": "clock", "wrong_block": "hand"}
_SEGMENT_COLORS = {"study": theme.PRIMARY, "play": "#D97706", "other": theme.SKY}
_SEGMENT_COLORS_DARK = {"study": theme.PRIMARY, "play": "#F0A94E", "other": theme.SKY}
_LEGEND_NAMES = {"study": "legendStudy", "play": "legendPlay", "other": "legendOther"}


class SegmentedTimeBar(QWidget):
    """Multi-color rounded bar (study/play/other + remaining track). Owner: SV-UI · Task: T-016"""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.segments: tuple[BarSegment, ...] = ()
        self.remaining_label = ""
        self._track_color = theme.LIGHT_PALETTE.TONAL
        self._colors = _SEGMENT_COLORS
        self.setFixedHeight(12)
        self.setMouseTracking(True)

    def set_track_color(self, color: str, *, dark: bool = False) -> None:
        self._track_color = color
        self._colors = _SEGMENT_COLORS_DARK if dark else _SEGMENT_COLORS
        self.update()

    def set_segments(self, segments: tuple[BarSegment, ...], remaining_label: str = "") -> None:
        self.segments = segments
        self.remaining_label = remaining_label
        self.update()

    def _segment_spans(self, width: float) -> list[tuple[float, float, BarSegment]]:
        spans: list[tuple[float, float, BarSegment]] = []
        x = 0.0
        for seg in self.segments:
            if seg.permille <= 0 or x >= width:
                continue
            seg_w = min(width - x, max(4.0, width * seg.permille / 1000.0))
            spans.append((x, x + seg_w, seg))
            x += seg_w + 1.5
        return spans

    def tooltip_at(self, pos_x: float) -> str:
        w = float(self.width())
        if w <= 0:
            return ""
        for start, end, seg in self._segment_spans(w):
            if start <= pos_x <= end:
                return seg.label
        return self.remaining_label

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        tip = self.tooltip_at(event.position().x())
        if tip:
            QToolTip.showText(event.globalPosition().toPoint(), tip, self)
        else:
            QToolTip.hideText()
        super().mouseMoveEvent(event)

    def paintEvent(self, _event: QPaintEvent) -> None:
        w, h = self.width(), self.height()
        if w <= 0 or h <= 0:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(0, 0, w, h), 3.0, 3.0)
        painter.setClipPath(clip)
        painter.fillRect(0, 0, w, h, QColor(self._track_color))

        for start, end, seg in self._segment_spans(float(w)):
            painter.fillRect(QRectF(start, 0, end - start, h), QColor(self._colors.get(seg.kind, theme.MUTED)))
        painter.end()


def _compute_popup_pos(
    full: QRect,
    avail: QRect,
    icon_rect: QRect,
    size: QSize,
    cursor_pos: QPoint | None = None,
) -> QPoint:
    """Place the flyout beside whichever screen edge holds the taskbar (bottom/top/left/right)."""
    w, h = size.width(), size.height()
    pad_x, pad_y = 12, 8
    has_icon = icon_rect.width() > 0 and icon_rect.height() > 0
    anchor = icon_rect.center() if has_icon else (cursor_pos if cursor_pos and full.contains(cursor_pos) else None)

    if avail.top() > full.top():
        edge = "top"
    elif avail.bottom() < full.bottom():
        edge = "bottom"
    elif avail.left() > full.left():
        edge = "left"
    elif avail.right() < full.right():
        edge = "right"
    elif anchor is not None and anchor.y() <= avail.top() + max(48, avail.height() // 4):
        edge = "top"
    else:
        edge = "bottom"

    if edge in ("left", "right"):
        raw_y = anchor.y() - h // 2 if anchor is not None else avail.bottom() - h - pad_y
        y = max(avail.top() + pad_y, min(raw_y, avail.bottom() - h - pad_y))
        x = avail.left() + pad_x if edge == "left" else avail.right() - w - pad_x
        return QPoint(x, y)
    raw_x = anchor.x() - w // 2 if anchor is not None else avail.right() - w - pad_x
    x = max(avail.left() + pad_x, min(raw_x, avail.right() - w - pad_x))
    y = avail.top() + pad_y if edge == "top" else avail.bottom() - h - pad_y
    return QPoint(x, y)


class _AutoSizingStack(QStackedWidget):
    """QStackedWidget sized to its active page so returning to Overview shrinks the popup."""

    def sizeHint(self) -> QSize:
        cur = self.currentWidget()
        return cur.sizeHint() if cur is not None else super().sizeHint()

    def minimumSizeHint(self) -> QSize:
        cur = self.currentWidget()
        return cur.minimumSizeHint() if cur is not None else super().minimumSizeHint()


class TrayPopup(QWidget):
    """Flyout card shown on tray left-click; display + signal emission only. Owner: SV-UI · Task: T-016"""

    def __init__(
        self,
        on_view: Callable[[str], object],
        on_request: Callable[[str], object],
        on_switch_lang: Callable[[str], object],
        on_switch_theme: Callable[[str], object] | None = None,
        app_icon: QIcon | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._on_view, self._on_request, self._on_switch_lang = on_view, on_request, on_switch_lang
        self._on_switch_theme = on_switch_theme or (lambda _m: None)
        self._dark = False
        self._theme_mode = "system"
        self._last_phase = "IDLE"
        self._last_phase_icon = "moon"
        self._app_icon = app_icon if app_icon is not None and not app_icon.isNull() else None
        self._closed_mono = -1.0
        self._last_icon_rect: QRect | None = None
        self.setWindowFlags(
            Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint | Qt.WindowType.NoDropShadowWindowHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setStyleSheet(_STYLESHEET)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(6, 6, 6, 6)
        self.card = QFrame(self)
        self.card.setObjectName("card")
        self.card.setFixedWidth(368)
        outer.addWidget(self.card)

        body = QVBoxLayout(self.card)
        body.setContentsMargins(16, 14, 16, 14)
        body.setSpacing(10)
        self.lang_buttons: dict[str, QPushButton] = {}
        self.segment_labels: dict[str, QLabel] = {}
        self.request_buttons: dict[str, QPushButton] = {}
        self.view_buttons: dict[str, QPushButton] = {}
        body.addLayout(self._build_header())
        self.stack = _AutoSizingStack(self.card)
        self.overview_page = self._build_overview_page()
        self.today_view = TodayView(on_back=self.show_overview, parent=self.stack)
        self.rules_view = RulesView(on_back=self.show_overview, parent=self.stack)
        self.changes_view = ChangesView(on_back=self.show_overview, parent=self.stack)
        self.stack.addWidget(self.overview_page)
        self.stack.addWidget(self.today_view)
        self.stack.addWidget(self.rules_view)
        self.stack.addWidget(self.changes_view)
        body.addWidget(self.stack)

    def _build_overview_page(self) -> QWidget:
        page = QWidget(self.card)
        col = QVBoxLayout(page)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(10)
        col.addWidget(self._build_time_card())
        col.addLayout(self._build_actions())
        div = QFrame(page)
        div.setObjectName("divider")
        col.addWidget(div)
        col.addLayout(self._build_nav_list())
        return page

    def _build_header(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(8)
        self.icon_label = QLabel(self.card)
        pm = (
            self._app_icon.pixmap(22, 22)
            if self._app_icon is not None
            else icons.render_pixmap("shield", 20, theme.PRIMARY)
        )
        self.icon_label.setPixmap(pm)
        row.addWidget(self.icon_label)
        self.title_label = QLabel("", self.card)
        self.title_label.setObjectName("titleLabel")
        row.addWidget(self.title_label)

        self.phase_badge_box = QFrame(self.card)
        self.phase_badge_box.setObjectName("phaseBadgeBox")
        badge_row = QHBoxLayout(self.phase_badge_box)
        badge_row.setContentsMargins(7, 2, 8, 2)
        badge_row.setSpacing(5)
        self.phase_icon_label = QLabel(self.phase_badge_box)
        self.phase_icon_label.setFixedSize(13, 13)
        self.phase_label = QLabel(self.phase_badge_box)
        self.phase_label.setObjectName("phasePill")
        badge_row.addWidget(self.phase_icon_label)
        badge_row.addWidget(self.phase_label)
        row.addWidget(self.phase_badge_box)

        row.addStretch()
        self.theme_menu = QMenu(self)
        self.theme_menu.setObjectName("themeMenu")
        self.theme_group = QActionGroup(self.theme_menu)
        self.theme_actions = {}
        for mode in ("light", "dark", "system"):
            act = self.theme_menu.addAction("")
            act.setCheckable(True)
            self.theme_group.addAction(act)
            act.triggered.connect(lambda _c=False, m=mode: self._on_switch_theme(m))
            self.theme_actions[mode] = act

        self.theme_btn = QPushButton("", self.card)
        self.theme_btn.setObjectName("themeBtn")
        self.theme_btn.setIcon(icons.render_icon(_THEME_ICONS[self._theme_mode], 14, theme.PRIMARY_DARK))
        self.theme_btn.setIconSize(QSize(14, 14))
        self.theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_btn.clicked.connect(self._open_theme_menu)
        row.addWidget(self.theme_btn)

        for code in ("vi", "en"):
            btn = QPushButton("", self.card)
            btn.setObjectName("langPill")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, k=code: self._on_switch_lang(k))
            self.lang_buttons[code] = btn
            row.addWidget(btn)
        return row

    def _open_theme_menu(self) -> None:
        self.theme_menu.exec(self.theme_btn.mapToGlobal(QPoint(0, self.theme_btn.height() + 2)))

    def _build_time_card(self) -> QFrame:
        box = QFrame(self.card)
        box.setObjectName("heroCard")
        col = QVBoxLayout(box)
        col.setContentsMargins(14, 12, 14, 12)
        col.setSpacing(8)
        self.headline_label = QLabel(box)
        self.headline_label.setObjectName("headlineLabel")
        self.headline_label.setWordWrap(True)
        self.time_bar = SegmentedTimeBar(box)
        legend = QHBoxLayout()
        legend.setSpacing(6)
        for kind, obj_name in _LEGEND_NAMES.items():
            chip = QLabel(box)
            chip.setObjectName(obj_name)
            self.segment_labels[kind] = chip
            legend.addWidget(chip)
        legend.addStretch()
        self.subtext_label = QLabel(box)
        self.subtext_label.setObjectName("subtextLabel")
        self.subtext_label.setWordWrap(True)
        self.budgets_label = QLabel(box)
        self.budgets_label.setObjectName("subtextLabel")
        self.budgets_label.setWordWrap(True)
        self.budgets_label.hide()
        col.addWidget(self.headline_label)
        col.addWidget(self.time_bar)
        col.addLayout(legend)
        col.addWidget(self.subtext_label)
        col.addWidget(self.budgets_label)
        return box

    def _build_actions(self) -> QVBoxLayout:
        col = QVBoxLayout()
        col.setSpacing(6)
        for name, obj, icon_color in (
            ("more_time", "primaryBtn", theme.SURFACE),
            ("wrong_block", "secondaryBtn", theme.PRIMARY_DARK),
        ):
            btn = QPushButton(self.card)
            btn.setObjectName(obj)
            btn.setIcon(icons.render_icon(_REQ_ICONS[name], 16, icon_color))
            btn.setIconSize(QSize(16, 16))
            btn.setMinimumHeight(40)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, n=name: self._trigger_request(n))
            self.request_buttons[name] = btn
            col.addWidget(btn)
        return col

    def _build_nav_list(self) -> QVBoxLayout:
        col = QVBoxLayout()
        col.setSpacing(2)
        for name in ("today", "rules", "changes"):
            btn = QPushButton(self.card)
            btn.setObjectName("navRow")
            btn.setIcon(icons.render_icon(_VIEW_ICONS[name], 16, theme.PRIMARY_DARK))
            btn.setIconSize(QSize(16, 16))
            btn.setMinimumHeight(38)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, n=name: self._trigger_view(n))
            self.view_buttons[name] = btn
            col.addWidget(btn)
        return col

    def _trigger_request(self, name: str) -> None:
        self.hide()
        self._on_request(name)

    def _trigger_view(self, name: str) -> None:
        if name == "today":
            self.show_today()
            self._on_view(name)
            return
        if name == "rules":
            self.show_rules()
            self._on_view(name)
            return
        if name == "changes":
            self.show_changes()
            self._on_view(name)
            return
        self.hide()
        self._on_view(name)

    def show_overview(self) -> None:
        self.stack.setCurrentWidget(self.overview_page)
        self.stack.updateGeometry()
        self.adjustSize()
        if self.isVisible() and self._last_icon_rect is not None:
            self._place_near(self._last_icon_rect)

    def show_today(self) -> None:
        self.stack.setCurrentWidget(self.today_view)
        self.stack.updateGeometry()
        self.adjustSize()
        if self.isVisible() and self._last_icon_rect is not None:
            self._place_near(self._last_icon_rect)

    def show_today_near(self, icon_rect: QRect) -> None:
        self.show_today()
        self._place_near(icon_rect)
        self.show()
        self._place_near(icon_rect)
        self.raise_()
        self.activateWindow()

    def refresh_today(self, snap: TodaySnapshot) -> None:
        self.today_view.refresh(snap)

    def show_rules(self) -> None:
        self.stack.setCurrentWidget(self.rules_view)
        self.stack.updateGeometry()
        self.adjustSize()
        if self.isVisible() and self._last_icon_rect is not None:
            self._place_near(self._last_icon_rect)

    def show_rules_near(self, icon_rect: QRect) -> None:
        self.show_rules()
        self._place_near(icon_rect)
        self.show()
        self._place_near(icon_rect)
        self.raise_()
        self.activateWindow()

    def refresh_rules(self, snap: RulesSnapshot) -> None:
        self.rules_view.refresh(snap)
        if self.stack.currentWidget() is self.rules_view:
            self.stack.updateGeometry()
            self.adjustSize()
            if self.isVisible() and self._last_icon_rect is not None:
                self._place_near(self._last_icon_rect)

    def show_changes(self) -> None:
        self.stack.setCurrentWidget(self.changes_view)
        self.stack.updateGeometry()
        self.adjustSize()
        if self.isVisible() and self._last_icon_rect is not None:
            self._place_near(self._last_icon_rect)

    def show_changes_near(self, icon_rect: QRect) -> None:
        self.show_changes()
        self._place_near(icon_rect)
        self.show()
        self._place_near(icon_rect)
        self.raise_()
        self.activateWindow()

    def refresh_changes(self, snap: ChangesSnapshot) -> None:
        self.changes_view.refresh(snap)
        if self.stack.currentWidget() is self.changes_view:
            self.stack.updateGeometry()
            self.adjustSize()
            if self.isVisible() and self._last_icon_rect is not None:
                self._place_near(self._last_icon_rect)

    def apply_theme(self, mode: str, dark: bool) -> None:
        """Apply Light or Dark solid tonal palette across popup, menus, icons, and inline tabs."""
        self._theme_mode = mode
        self._dark = dark
        p = theme.palette(dark)
        theme.apply_stylesheet(self, _build_popup_stylesheet(p))
        theme.apply_stylesheet(self.theme_menu, _build_popup_stylesheet(p))
        self.time_bar.set_track_color(p.TONAL, dark=dark)
        self.theme_btn.setIcon(icons.render_icon(_THEME_ICONS.get(mode, "monitor"), 14, p.PRIMARY_TEXT))
        for mode_key, act in self.theme_actions.items():
            act.setChecked(mode_key == mode)
            act.setIcon(icons.render_icon(_THEME_ICONS[mode_key], 14, p.PRIMARY_TEXT))
        if self._app_icon is None:
            self.icon_label.setPixmap(icons.render_pixmap("shield", 20, p.PRIMARY_TEXT))
        icon_color = _phase_icon_colors(p).get(self._last_phase, p.MUTED)
        self.phase_icon_label.setPixmap(icons.render_pixmap(self._last_phase_icon, 13, icon_color))
        self.request_buttons["more_time"].setIcon(icons.render_icon(_REQ_ICONS["more_time"], 16, "#FFFFFF"))
        self.request_buttons["wrong_block"].setIcon(icons.render_icon(_REQ_ICONS["wrong_block"], 16, p.PRIMARY_TEXT))
        for name, btn in self.view_buttons.items():
            btn.setIcon(icons.render_icon(_VIEW_ICONS[name], 16, p.PRIMARY_TEXT))
        self.today_view.apply_theme(dark)
        self.rules_view.apply_theme(dark)
        self.changes_view.apply_theme(dark)

    def refresh(self, snap: PopupSnapshot) -> None:
        p = theme.palette(self._dark)
        self._last_phase = snap.phase
        self._last_phase_icon = snap.phase_icon
        self.title_label.setText(snap.app_name)
        icon_color = _phase_icon_colors(p).get(snap.phase, p.MUTED)
        self.phase_icon_label.setPixmap(icons.render_pixmap(snap.phase_icon, 13, icon_color))
        self.phase_label.setText(snap.phase_badge)
        for widget in (self.phase_badge_box, self.phase_label):
            if widget.property("phase") != snap.phase:
                widget.setProperty("phase", snap.phase)
                widget.style().unpolish(widget)
                widget.style().polish(widget)
        if "theme_menu" in snap.labels:
            self.theme_btn.setToolTip(snap.labels["theme_menu"])
            self.theme_btn.setAccessibleName(snap.labels["theme_menu"])
        for mode_key, act in self.theme_actions.items():
            if (lbl_key := f"theme_{mode_key}") in snap.labels:
                act.setText(snap.labels[lbl_key])
            act.setChecked(mode_key == self._theme_mode)
        self.headline_label.setText(snap.headline)
        self.subtext_label.setText(snap.subtext)
        has_segments = bool(snap.segments)
        self.time_bar.setVisible(has_segments)
        self.time_bar.set_segments(snap.segments, snap.remaining_label)
        for chip in self.segment_labels.values():
            chip.setVisible(has_segments)
        for seg in snap.segments:
            if seg.kind in self.segment_labels:
                self.segment_labels[seg.kind].setText(seg.label)
        self.budgets_label.setText(" · ".join(snap.budget_labels))
        self.budgets_label.setVisible(bool(snap.budget_labels))
        for name, btn in self.request_buttons.items():
            btn.setText(f" {snap.labels[name]}")
        for name, btn in self.view_buttons.items():
            btn.setText(f" {snap.labels[name]}")
        for code, btn in self.lang_buttons.items():
            btn.setText(snap.labels[f"lang_short_{code}"])
            btn.setChecked(code == snap.locale)
        self.adjustSize()

    def hideEvent(self, event: QHideEvent) -> None:
        self._closed_mono = time.monotonic()
        super().hideEvent(event)

    def toggle_near(self, icon_rect: QRect) -> None:
        if self.isVisible():
            self.hide()
            return
        if 0 <= (time.monotonic() - self._closed_mono) < 0.15:
            return
        self.show_overview()
        self._place_near(icon_rect)
        self.show()
        self._place_near(icon_rect)
        self.raise_()
        self.activateWindow()

    def _place_near(self, icon_rect: QRect) -> None:
        self._last_icon_rect = QRect(icon_rect)
        if (lay := self.layout()) is not None:
            lay.activate()
        self.adjustSize()
        screen = (
            QGuiApplication.screenAt(icon_rect.center())
            or QGuiApplication.screenAt(QCursor.pos())
            or QApplication.primaryScreen()
        )
        if screen is None:
            return
        pos = _compute_popup_pos(
            full=screen.geometry(),
            avail=screen.availableGeometry(),
            icon_rect=icon_rect,
            size=self.sizeHint(),
            cursor_pos=QCursor.pos(),
        )
        self.move(pos)
