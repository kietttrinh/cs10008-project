"""LockScreenWindow: full-screen NT1/NT3/NT4/NT6 lock overlay with restricted WebView and scrollable NT6 menu.

Owner: SV-UI · Task: T-080
"""

from __future__ import annotations

from collections.abc import Callable

from ogk_core.protocol import ipc
from PySide6.QtCore import QPoint, QSize, Qt, QUrl, Signal
from PySide6.QtGui import QActionGroup, QCloseEvent, QGuiApplication, QKeyEvent, QScreen
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMenu,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from tray import icons, theme
from tray.windows.lock_presenter import LockScreenPresenter, LockSnapshot, is_allowed_help_url


def _build_lock_stylesheet(p: theme.Palette) -> str:
    return f"""
QWidget {{ font-family: {theme.FONT_SANS}; }}
QWidget#lockBackdrop {{
    background-color: {p.BACKDROP_DARK};
}}
QFrame#lockCard {{
    background-color: {p.SURFACE};
    border: none;
    border-radius: 8px;
}}
QFrame#helpSidebar {{
    background-color: {p.SURFACE};
    border: none;
    border-radius: 8px;
}}
QScrollArea#helpScroll {{ border: none; background: transparent; }}
QWidget#helpScrollContent {{ background: transparent; }}
QLabel#brandBadge {{ font-size: 11pt; font-weight: 700; color: {p.PRIMARY_TEXT}; }}
QPushButton#themeBtn {{
    background-color: {p.SURFACE_ALT};
    border: none;
    border-radius: 6px;
    padding: 4px;
    min-width: 28px;
    max-width: 28px;
    min-height: 28px;
}}
QPushButton#themeBtn:hover {{ background-color: {p.TONAL}; }}
QPushButton#themeBtn:focus {{ border: 2px solid {p.PRIMARY_TEXT}; }}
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
    padding: 4px 10px;
    min-height: 28px;
    font-family: {theme.FONT_MONO};
    font-size: 8.5pt;
    font-weight: 700;
}}
QPushButton#langPill:hover {{ background-color: {p.TONAL}; color: {p.INK}; }}
QPushButton#langPill:checked {{
    background-color: {p.PRIMARY};
    color: #FFFFFF;
}}
QPushButton#langPill:focus {{ border: 2px solid {p.PRIMARY_TEXT}; }}
QLabel#lockTitle {{ font-size: 17pt; font-weight: 700; color: {p.INK}; }}
QFrame#reasonBox {{
    background-color: {p.SURFACE_ALT};
    border: none;
    border-radius: 6px;
}}
QLabel#reasonTitle {{ font-size: 10.5pt; font-weight: 700; color: {p.INK}; }}
QLabel#reasonBody {{ font-size: 10pt; color: {p.MUTED}; }}
QPushButton#moreTimeBtn {{
    background-color: {p.PRIMARY};
    color: #FFFFFF;
    border: none;
    border-radius: 6px;
    padding: 10px 18px;
    min-height: 42px;
    font-size: 10pt;
    font-weight: 700;
}}
QPushButton#moreTimeBtn:hover {{ background-color: {p.PRIMARY_DARK}; }}
QPushButton#moreTimeBtn:focus {{ border: 2px solid {p.INK}; }}
QLabel#requestStatus {{
    border: none;
    border-radius: 6px;
    padding: 8px 12px;
    font-size: 9.5pt;
    font-weight: 600;
}}
QLabel#requestStatus[status="pending"] {{ background-color: {p.ICE_BG}; color: {p.PRIMARY_TEXT}; }}
QLabel#requestStatus[status="approved"] {{ background-color: {p.SUCCESS_BG}; color: {p.SUCCESS_TEXT}; }}
QLabel#requestStatus[status="rejected"] {{ background-color: {p.WARN_BG}; color: {p.WARN_TEXT}; }}
QFrame#safetyBox {{
    background-color: {p.DANGER_BG};
    border: none;
    border-radius: 6px;
}}
QLabel#safetyHeading {{ font-size: 10pt; font-weight: 700; color: {p.DANGER_TEXT}; }}
QLabel#safetyBody {{ font-size: 9.5pt; font-weight: 600; color: {p.DANGER_DEEP}; }}
QLabel#helpHeading {{ font-size: 10pt; font-weight: 700; color: {p.INK}; }}
QPushButton#helpChip {{
    background-color: {p.SURFACE_ALT};
    color: {p.PRIMARY_TEXT};
    border: none;
    border-radius: 6px;
    padding: 8px 10px;
    min-height: 38px;
    font-family: {theme.FONT_MONO};
    font-size: 9pt;
    font-weight: 600;
    text-align: left;
}}
QPushButton#helpChip:hover {{ background-color: {p.TONAL}; }}
QPushButton#helpChip:checked {{
    background-color: {p.PRIMARY};
    color: #FFFFFF;
}}
QPushButton#helpChip:focus {{ border: 2px solid {p.PRIMARY_TEXT}; }}
QFrame#helpPanel {{
    background-color: {p.SURFACE};
    border: none;
    border-radius: 8px;
}}
QLabel#helpPanelTitle {{
    font-family: {theme.FONT_MONO};
    font-size: 10.5pt;
    font-weight: 700;
    color: {p.PRIMARY_TEXT};
}}
QLabel#helpPanelBody {{ font-size: 9.5pt; color: {p.INK}; }}
QPushButton#closeHelpBtn {{
    background-color: {p.TONAL};
    color: {p.INK};
    border: none;
    border-radius: 6px;
    padding: 6px 14px;
    min-height: 34px;
    font-size: 9.5pt;
    font-weight: 600;
}}
QPushButton#closeHelpBtn:hover {{ background-color: {p.TONAL_HOVER}; }}
QLabel#secondaryNotice {{ font-size: 13pt; font-weight: 600; color: {p.BORDER}; }}
"""


_STYLESHEET = _build_lock_stylesheet(theme.LIGHT_PALETTE)
_THEME_ICONS = {"light": "sun", "dark": "moon", "system": "monitor"}

_OVERLAY_FLAGS = Qt.WindowType.WindowStaysOnTopHint | Qt.WindowType.FramelessWindowHint | Qt.WindowType.Tool


def _plain_label(obj_name: str, parent: QWidget, *, wrap: bool = True) -> QLabel:
    lbl = QLabel("", parent)
    lbl.setObjectName(obj_name)
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setWordWrap(wrap)
    return lbl


def _create_restricted_web_view(parent: QWidget, allowed_fn: Callable[[], tuple[str, ...]]) -> QWidget | None:
    """Create a QWebEngineView locked strictly to allowed_fn() HTTPS domains (no address bar, no popups)."""
    try:
        from PySide6.QtWebEngineCore import QWebEnginePage
        from PySide6.QtWebEngineWidgets import QWebEngineView
    except ImportError:
        return None

    class _Nt6RestrictedPage(QWebEnginePage):
        def acceptNavigationRequest(self, url: QUrl | str, nav_type: object, is_main_frame: bool) -> bool:
            raw_url = url.toString() if isinstance(url, QUrl) else url
            return is_allowed_help_url(raw_url, allowed_fn())

        def createWindow(self, _window_type: object) -> QWebEnginePage | None:  # type: ignore[override]
            return None

    view = QWebEngineView(parent)
    view.setPage(_Nt6RestrictedPage(view))
    view.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
    view.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
    view.setMinimumHeight(460)
    return view


class _SecondaryLockCover(QWidget):
    """Calm dark cover for secondary monitors while primary LockScreenWindow is active."""

    def __init__(self, notice: str, screen: QScreen, active_fn: Callable[[], bool], *, dark: bool = False) -> None:
        super().__init__(None)
        self._active_fn = active_fn
        self.setObjectName("lockBackdrop")
        self.setWindowFlags(_OVERLAY_FLAGS)
        self.setStyleSheet(_build_lock_stylesheet(theme.palette(dark)))
        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.notice_label = _plain_label("secondaryNotice", self)
        self.notice_label.setText(notice)
        self.notice_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.notice_label)
        self.setGeometry(screen.geometry())

    def apply_theme(self, dark: bool) -> None:
        theme.apply_stylesheet(self, _build_lock_stylesheet(theme.palette(dark)))

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._active_fn():
            event.ignore()
            return
        super().closeEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape and self._active_fn():
            event.accept()
            return
        super().keyPressEvent(event)


class LockScreenWindow(QWidget):
    """Full-screen overlay lock window (Option B + H1 WebView, T-080); never unlocks locally.

    Owner: SV-UI · Task: T-080
    """

    more_time_clicked = Signal()
    switch_lang_clicked = Signal(str)
    switch_theme_clicked = Signal(str)
    lock_shown = Signal(int)

    def __init__(
        self,
        presenter: LockScreenPresenter,
        parent: QWidget | None = None,
        *,
        enable_web_view: bool = True,
    ) -> None:
        super().__init__(parent)
        self.presenter = presenter
        self._dark = False
        self._theme_mode = "system"
        self._enable_web_view = enable_web_view
        self.setObjectName("lockBackdrop")
        self.setWindowFlags(_OVERLAY_FLAGS)
        self.setStyleSheet(_STYLESHEET)
        self.lang_buttons: dict[str, QPushButton] = {}
        self.help_buttons: dict[str, QPushButton] = {}
        self._secondary_covers: list[_SecondaryLockCover] = []
        self.web_view: QWidget | None = None
        self._rendered_domains: tuple[str, ...] = ()
        self._loaded_help_url: str = ""
        self._build_ui()
        self._apply(self.presenter.snapshot())

    def _build_ui(self) -> None:
        outer = QHBoxLayout(self)
        outer.setContentsMargins(28, 28, 28, 28)
        outer.setSpacing(20)

        main_col = QVBoxLayout()
        main_col.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.card = self._build_lock_card()
        self.help_panel = self._build_help_panel(self)
        main_col.addWidget(self.card, 0, Qt.AlignmentFlag.AlignCenter)
        main_col.addWidget(self.help_panel, 1)

        self.help_sidebar = self._build_help_sidebar()
        outer.addLayout(main_col, 1)
        outer.addWidget(self.help_sidebar, 0)

    def _build_lock_card(self) -> QFrame:
        card = QFrame(self)
        card.setObjectName("lockCard")
        card.setMaximumWidth(680)
        card.setMinimumWidth(520)

        col = QVBoxLayout(card)
        col.setContentsMargins(24, 20, 24, 20)
        col.setSpacing(12)
        col.addLayout(self._build_header(card))

        self.title_label = _plain_label("lockTitle", card)
        col.addWidget(self.title_label)
        col.addWidget(self._build_reason_box(card))

        self.more_time_btn = QPushButton("", card)
        self.more_time_btn.setObjectName("moreTimeBtn")
        self.more_time_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.more_time_btn.clicked.connect(self.more_time_clicked.emit)
        col.addWidget(self.more_time_btn)

        self.request_status_label = _plain_label("requestStatus", card)
        col.addWidget(self.request_status_label)
        col.addWidget(self._build_safety_box(card))
        return card

    def _build_header(self, parent: QWidget) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(6)
        self.brand_icon_label = QLabel("", parent)
        self.brand_icon_label.setTextFormat(Qt.TextFormat.PlainText)
        self.brand_icon_label.setFixedSize(18, 18)
        self.brand_icon_label.setPixmap(icons.render_pixmap("shield", 18, theme.PRIMARY))
        self.brand_label = _plain_label("brandBadge", parent, wrap=False)
        row.addWidget(self.brand_icon_label)
        row.addWidget(self.brand_label)
        row.addStretch()
        self.theme_menu = QMenu(self)
        self.theme_menu.setObjectName("themeMenu")
        self.theme_group = QActionGroup(self.theme_menu)
        self.theme_actions = {}
        for mode in ("light", "dark", "system"):
            act = self.theme_menu.addAction("")
            act.setCheckable(True)
            self.theme_group.addAction(act)
            act.triggered.connect(lambda _c=False, m=mode: self._on_theme_selected(m))
            self.theme_actions[mode] = act

        self.theme_btn = QPushButton("", parent)
        self.theme_btn.setObjectName("themeBtn")
        self.theme_btn.setIcon(icons.render_icon(_THEME_ICONS[self._theme_mode], 14, theme.PRIMARY_DARK))
        self.theme_btn.setIconSize(QSize(14, 14))
        self.theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_btn.clicked.connect(self._open_theme_menu)
        row.addWidget(self.theme_btn)

        for code in ("vi", "en"):
            btn = QPushButton("", parent)
            btn.setObjectName("langPill")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, k=code: self.switch_lang_clicked.emit(k))
            self.lang_buttons[code] = btn
            row.addWidget(btn)
        return row

    def _build_reason_box(self, parent: QWidget) -> QFrame:
        box = QFrame(parent)
        box.setObjectName("reasonBox")
        col = QVBoxLayout(box)
        col.setContentsMargins(14, 12, 14, 12)
        col.setSpacing(6)
        self.reason_title_label = _plain_label("reasonTitle", box)
        self.reason_body_label = _plain_label("reasonBody", box)
        col.addWidget(self.reason_title_label)
        col.addWidget(self.reason_body_label)
        return box

    def _build_safety_box(self, parent: QWidget) -> QFrame:
        box = QFrame(parent)
        box.setObjectName("safetyBox")
        col = QVBoxLayout(box)
        col.setContentsMargins(14, 12, 14, 12)
        col.setSpacing(6)
        self.emergency_heading_label = _plain_label("safetyHeading", box)
        self.emergency_body_label = _plain_label("safetyBody", box)
        col.addWidget(self.emergency_heading_label)
        col.addWidget(self.emergency_body_label)
        return box

    def _build_help_sidebar(self) -> QFrame:
        sidebar = QFrame(self)
        sidebar.setObjectName("helpSidebar")
        sidebar.setFixedWidth(270)
        col = QVBoxLayout(sidebar)
        col.setContentsMargins(14, 16, 14, 16)
        col.setSpacing(10)

        self.help_heading_label = _plain_label("helpHeading", sidebar)
        col.addWidget(self.help_heading_label)

        self.help_scroll = QScrollArea(sidebar)
        self.help_scroll.setObjectName("helpScroll")
        self.help_scroll.setWidgetResizable(True)
        self.help_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        self._help_scroll_content = QWidget(self.help_scroll)
        self._help_scroll_content.setObjectName("helpScrollContent")
        self._help_list_layout = QVBoxLayout(self._help_scroll_content)
        self._help_list_layout.setContentsMargins(0, 0, 2, 0)
        self._help_list_layout.setSpacing(8)
        self._help_list_layout.addStretch()

        self.help_scroll.setWidget(self._help_scroll_content)
        col.addWidget(self.help_scroll, 1)
        return sidebar

    def _rebuild_help_buttons(self, domains: tuple[str, ...]) -> None:
        if domains == self._rendered_domains:
            return
        while self._help_list_layout.count() > 1:
            item = self._help_list_layout.takeAt(0)
            if item is not None and (widget := item.widget()) is not None:
                widget.deleteLater()
        self.help_buttons.clear()
        p = theme.palette(self._dark)
        for idx, domain in enumerate(domains):
            btn = QPushButton(f" {domain}", self._help_scroll_content)
            btn.setObjectName("helpChip")
            btn.setIcon(icons.render_icon("globe", 15, p.PRIMARY_TEXT))
            btn.setIconSize(QSize(15, 15))
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, d=domain: self._open_help(d))
            self.help_buttons[domain] = btn
            self._help_list_layout.insertWidget(idx, btn)
        self._rendered_domains = domains

    def _build_help_panel(self, parent: QWidget) -> QFrame:
        panel = QFrame(parent)
        panel.setObjectName("helpPanel")
        panel.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self._help_panel_layout = QVBoxLayout(panel)
        self._help_panel_layout.setContentsMargins(14, 12, 14, 14)
        self._help_panel_layout.setSpacing(10)

        top = QHBoxLayout()
        self.help_panel_title = _plain_label("helpPanelTitle", panel, wrap=False)
        self.close_help_btn = QPushButton("", panel)
        self.close_help_btn.setObjectName("closeHelpBtn")
        self.close_help_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_help_btn.clicked.connect(self._close_help)
        top.addWidget(self.help_panel_title, 1)
        top.addWidget(self.close_help_btn)
        self._help_panel_layout.addLayout(top)

        self.help_panel_body = _plain_label("helpPanelBody", panel)
        self._help_panel_layout.addWidget(self.help_panel_body)
        return panel

    def _ensure_web_view(self) -> QWidget | None:
        if not self._enable_web_view:
            return None
        if self.web_view is None:
            self.web_view = _create_restricted_web_view(self.help_panel, lambda: self.presenter.help_domains)
            if self.web_view is not None:
                self._help_panel_layout.addWidget(self.web_view, 1)
        return self.web_view

    def _sync_help_view(self, snap: LockSnapshot) -> None:
        showing_help = bool(snap.selected_help_domain)
        self.card.setVisible(not showing_help)
        self.help_panel.setVisible(showing_help)
        self.help_panel_title.setText(snap.selected_help_domain)
        self.help_panel_body.setText(snap.help_panel_body)
        self.close_help_btn.setText(snap.close_help_label)
        for domain, btn in self.help_buttons.items():
            btn.setChecked(domain == snap.selected_help_domain)
        if showing_help:
            wv = self._ensure_web_view()
            if wv is not None:
                self.help_panel_body.setVisible(False)
                wv.setVisible(True)
                if self._loaded_help_url != snap.selected_help_url:
                    self._loaded_help_url = snap.selected_help_url
                    wv.setUrl(QUrl(snap.selected_help_url))  # type: ignore[attr-defined]
            else:
                self.help_panel_body.setVisible(True)
        elif self.web_view is not None and self._loaded_help_url:
            self._loaded_help_url = ""
            self.web_view.setUrl(QUrl("about:blank"))  # type: ignore[attr-defined]

    def _open_help(self, domain: str) -> None:
        self._apply(self.presenter.select_help_domain(domain))

    def _close_help(self) -> None:
        self._apply(self.presenter.close_help_panel())

    def _apply(self, snap: LockSnapshot) -> None:
        self._rebuild_help_buttons(snap.help_domains)
        self.brand_label.setText(snap.app_name)
        self.title_label.setText(snap.title)
        self.reason_title_label.setText(snap.reason_title)
        self.reason_title_label.setVisible(bool(snap.reason_title))
        self.reason_body_label.setText(snap.reason_body)
        self.more_time_btn.setText(snap.more_time_label)
        self.more_time_btn.setAccessibleName(snap.more_time_label)

        self.request_status_label.setText(snap.request_status_text)
        self.request_status_label.setProperty("status", snap.request_status_kind)
        self.request_status_label.style().unpolish(self.request_status_label)
        self.request_status_label.style().polish(self.request_status_label)
        self.request_status_label.setVisible(bool(snap.request_status_text))

        self.emergency_heading_label.setText(snap.emergency_heading)
        self.emergency_body_label.setText(snap.emergency_body)
        self.help_heading_label.setText(snap.help_heading)
        self._sync_help_view(snap)

        self.lang_buttons["vi"].setText(snap.lang_vi_label)
        self.lang_buttons["vi"].setChecked(snap.locale == "vi")
        self.lang_buttons["en"].setText(snap.lang_en_label)
        self.lang_buttons["en"].setChecked(snap.locale == "en")
        if snap.theme_menu_label:
            self.theme_btn.setToolTip(snap.theme_menu_label)
            self.theme_btn.setAccessibleName(snap.theme_menu_label)
        for mode_key, label in (
            ("light", snap.theme_light_label),
            ("dark", snap.theme_dark_label),
            ("system", snap.theme_system_label),
        ):
            if label:
                self.theme_actions[mode_key].setText(label)
            self.theme_actions[mode_key].setChecked(mode_key == self._theme_mode)
        for cover in self._secondary_covers:
            cover.notice_label.setText(snap.secondary_notice)

    def _clear_secondary_covers(self) -> None:
        for cover in self._secondary_covers:
            cover.hide()
            cover.deleteLater()
        self._secondary_covers.clear()

    def _cover_all_screens(self, notice: str) -> None:
        primary = QGuiApplication.primaryScreen()
        if primary is not None:
            self.setGeometry(primary.geometry())
        self._clear_secondary_covers()
        for scr in QGuiApplication.screens():
            if primary is not None and scr is primary:
                continue
            cover = _SecondaryLockCover(notice, scr, lambda: self.presenter.active, dark=self._dark)
            cover.show()
            cover.raise_()
            self._secondary_covers.append(cover)

    def show_lock(self, msg: ipc.ShowLockScreen) -> None:
        """Display the full-screen lock across all monitors and emit lock_shown(generation)."""
        snap = self.presenter.apply_show(msg)
        if snap is None:
            return
        self._apply(snap)
        self._cover_all_screens(snap.secondary_notice)
        self.show()
        self.raise_()
        self.activateWindow()
        self.more_time_btn.setFocus()
        self.lock_shown.emit(snap.generation)

    def clear_lock(self, msg: ipc.ClearLockScreen) -> None:
        """Dismiss the lock screen when generation matches or is 0."""
        snap = self.presenter.apply_clear(msg)
        if snap is None:
            return
        self._apply(snap)
        self.dismiss()

    def show_request_update(self, msg: ipc.RequestUpdate) -> None:
        """Update inline parent-reply status on the lock screen."""
        self._apply(self.presenter.apply_request_update(msg))

    def on_disconnected(self) -> None:
        """Dismiss immediately when the service pipe disconnects (NT1)."""
        self._apply(self.presenter.on_disconnected())
        self.dismiss()

    def _open_theme_menu(self) -> None:
        self.theme_menu.exec(self.theme_btn.mapToGlobal(QPoint(0, self.theme_btn.height() + 2)))

    def _on_theme_selected(self, mode: str) -> None:
        self.apply_theme(theme.resolve_is_dark(mode), mode)
        self.switch_theme_clicked.emit(mode)

    def apply_theme(self, dark: bool, mode: str | None = None) -> None:
        """Apply Light or Dark solid tonal palette to LockScreenWindow."""
        self._dark = dark
        if mode in ("light", "dark", "system"):
            self._theme_mode = mode
        p = theme.palette(dark)
        qss = _build_lock_stylesheet(p)
        theme.apply_stylesheet(self, qss)
        theme.apply_stylesheet(self.theme_menu, qss)
        self.brand_icon_label.setPixmap(icons.render_pixmap("shield", 18, p.PRIMARY_TEXT))
        self.theme_btn.setIcon(icons.render_icon(_THEME_ICONS.get(self._theme_mode, "monitor"), 14, p.PRIMARY_TEXT))
        for mode_key, act in self.theme_actions.items():
            act.setChecked(mode_key == self._theme_mode)
            act.setIcon(icons.render_icon(_THEME_ICONS[mode_key], 14, p.PRIMARY_TEXT))
        for btn in self.help_buttons.values():
            btn.setIcon(icons.render_icon("globe", 15, p.PRIMARY_TEXT))
        for cover in self._secondary_covers:
            cover.apply_theme(dark)

    def retranslate(self) -> None:
        self._apply(self.presenter.snapshot())

    def dismiss(self) -> None:
        if self.web_view is not None and self._loaded_help_url:
            self._loaded_help_url = ""
            self.web_view.setUrl(QUrl("about:blank"))  # type: ignore[attr-defined]
        self._clear_secondary_covers()
        self.hide()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.presenter.active:
            event.ignore()
            return
        super().closeEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape and self.presenter.active:
            event.accept()
            return
        super().keyPressEvent(event)
