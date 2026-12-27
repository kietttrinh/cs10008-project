"""TrayPopup: child-friendly JetBrains-Toolbox-style flyout card opened on tray left-click.

Owner: SV-UI · Task: T-016
"""

from __future__ import annotations

import time
from collections.abc import Callable

from PySide6.QtCore import QRect, QRectF, QSize, Qt
from PySide6.QtGui import (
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
    QPushButton,
    QStackedWidget,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from tray.presenter import BarSegment, PopupSnapshot
from tray.windows.changes_presenter import ChangesSnapshot
from tray.windows.changes_window import ChangesView
from tray.windows.rules_presenter import RulesSnapshot
from tray.windows.rules_window import RulesView
from tray.windows.today_presenter import TodaySnapshot
from tray.windows.today_window import TodayView

_STYLESHEET = """
QFrame#card {
    background-color: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 14px;
    font-family: "Segoe UI", sans-serif;
}
QLabel#titleLabel { font-size: 13pt; font-weight: 700; color: #0F172A; }
QLabel#phasePill {
    background-color: #EFF6FF;
    color: #1E40AF;
    border-radius: 10px;
    padding: 3px 10px;
    font-size: 9pt;
    font-weight: 600;
}
QPushButton#langPill {
    background-color: #F1F5F9;
    color: #475569;
    border: 1px solid #CBD5E1;
    border-radius: 8px;
    padding: 3px 8px;
    font-size: 9pt;
    font-weight: 600;
}
QPushButton#langPill:checked { background-color: #2563EB; color: #FFFFFF; border-color: #2563EB; }
QFrame#heroCard { background-color: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 10px; }
QLabel#headlineLabel { font-size: 14pt; font-weight: 700; color: #0F172A; }
QLabel#subtextLabel { font-size: 9.5pt; color: #475569; }
QLabel#legendStudy {
    background-color: #DBEAFE; color: #1E40AF; border-radius: 7px; padding: 2px 7px; font-size: 8.5pt; font-weight: 600;
}
QLabel#legendPlay {
    background-color: #FEF3C7; color: #92400E; border-radius: 7px; padding: 2px 7px; font-size: 8.5pt; font-weight: 600;
}
QLabel#legendOther {
    background-color: #EDE9FE; color: #5B21B6; border-radius: 7px; padding: 2px 7px; font-size: 8.5pt; font-weight: 600;
}
QPushButton#primaryBtn {
    background-color: #2563EB;
    color: #FFFFFF;
    border: none;
    border-radius: 9px;
    padding: 8px 12px;
    font-size: 10pt;
    font-weight: 600;
    text-align: left;
}
QPushButton#primaryBtn:hover { background-color: #1D4ED8; }
QPushButton#secondaryBtn {
    background-color: #F1F5F9;
    color: #0F172A;
    border: 1px solid #E2E8F0;
    border-radius: 9px;
    padding: 8px 12px;
    font-size: 10pt;
    font-weight: 600;
    text-align: left;
}
QPushButton#secondaryBtn:hover { background-color: #E2E8F0; }
QPushButton#navRow {
    background-color: transparent;
    color: #1E293B;
    border: none;
    border-radius: 8px;
    padding: 8px 10px;
    font-size: 10pt;
    text-align: left;
}
QPushButton#navRow:hover { background-color: #F1F5F9; }
QFrame#divider { background-color: #E2E8F0; max-height: 1px; }
"""

_VIEW_ICONS = {"today": "📊", "rules": "📜", "changes": "🔔"}
_REQ_ICONS = {"more_time": "⏰", "wrong_block": "🙋"}
_SEGMENT_COLORS = {"study": "#2563EB", "play": "#F59E0B", "other": "#8B5CF6"}
_LEGEND_NAMES = {"study": "legendStudy", "play": "legendPlay", "other": "legendOther"}


class SegmentedTimeBar(QWidget):
    """Multi-color rounded bar (study/play/other + remaining track). Owner: SV-UI · Task: T-016"""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.segments: tuple[BarSegment, ...] = ()
        self.remaining_label = ""
        self.setFixedHeight(12)
        self.setMouseTracking(True)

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
        clip.addRoundedRect(QRectF(0, 0, w, h), h / 2, h / 2)
        painter.setClipPath(clip)
        painter.fillRect(0, 0, w, h, QColor("#E2E8F0"))

        for start, end, seg in self._segment_spans(float(w)):
            painter.fillRect(QRectF(start, 0, end - start, h), QColor(_SEGMENT_COLORS.get(seg.kind, "#64748B")))
        painter.end()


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
        app_icon: QIcon | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._on_view, self._on_request, self._on_switch_lang = on_view, on_request, on_switch_lang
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
        if self._app_icon is not None:
            icon_lbl = QLabel(self.card)
            icon_lbl.setPixmap(self._app_icon.pixmap(22, 22))
            row.addWidget(icon_lbl)
        self.title_label = QLabel("", self.card)
        self.title_label.setObjectName("titleLabel")
        self.phase_label = QLabel(self.card)
        self.phase_label.setObjectName("phasePill")
        row.addWidget(self.title_label)
        row.addWidget(self.phase_label)
        row.addStretch()
        for code in ("vi", "en"):
            btn = QPushButton("", self.card)
            btn.setObjectName("langPill")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, k=code: self._on_switch_lang(k))
            self.lang_buttons[code] = btn
            row.addWidget(btn)
        return row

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
        for name, obj in (("more_time", "primaryBtn"), ("wrong_block", "secondaryBtn")):
            btn = QPushButton(self.card)
            btn.setObjectName(obj)
            btn.setMinimumHeight(42)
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
            btn.setMinimumHeight(40)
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

    def refresh(self, snap: PopupSnapshot) -> None:
        self.title_label.setText(snap.app_name if self._app_icon is not None else f"🛡️ {snap.app_name}")
        self.phase_label.setText(snap.phase_badge)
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
            btn.setText(f"{_REQ_ICONS[name]}  {snap.labels[name]}")
        for name, btn in self.view_buttons.items():
            btn.setText(f"{_VIEW_ICONS[name]}  {snap.labels[name]}")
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
        avail = screen.availableGeometry()
        w, h = self.sizeHint().width(), self.sizeHint().height()
        anchor_x = icon_rect.center().x() - w // 2 if icon_rect.width() > 0 else avail.right() - w - 12
        x = max(avail.left() + 12, min(anchor_x, avail.right() - w - 12))
        y = (
            avail.top() + 8
            if icon_rect.height() > 0 and icon_rect.bottom() <= avail.top() + 8
            else avail.bottom() - h - 8
        )
        self.move(x, y)
