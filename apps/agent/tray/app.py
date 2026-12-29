"""TrayApp: QSystemTrayIcon, left-click Toolbox flyout, right-click menu, runtime retranslate. See docs/08 §4.

Owner: SV-UI · Task: T-016, T-070, T-071, T-127
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc
from PySide6.QtCore import QObject, QTimer, Signal
from PySide6.QtGui import QAction, QActionGroup, QGuiApplication, QIcon
from PySide6.QtWidgets import QApplication, QMenu, QStyle, QSystemTrayIcon

from tray import theme
from tray.popup import TrayPopup
from tray.prefs import PrefsStore
from tray.presenter import TrayPresenter
from tray.windows.blocked_presenter import BlockedPresenter
from tray.windows.blocked_window import BlockedWindow
from tray.windows.changes_presenter import ChangesPresenter
from tray.windows.grace_presenter import GracePresenter
from tray.windows.grace_window import GraceWindow
from tray.windows.lock_presenter import LockScreenPresenter
from tray.windows.lock_window import LockScreenWindow
from tray.windows.request_dialog import RequestDialog
from tray.windows.request_presenter import RequestKind, RequestPresenter
from tray.windows.rules_presenter import RulesPresenter
from tray.windows.today_presenter import TodayPresenter

VIEW_ACTIONS = ("today", "rules", "changes")
REQUEST_ACTIONS = ("more_time", "wrong_block")
LANGS = ("vi", "en")
LOGO_PATH = Path(__file__).resolve().parent / "assets" / "ogk.png"
RULES_WAIT_TIMEOUT_MS = 6000


def _build_context_menu_stylesheet(p: theme.Palette) -> str:
    return f"""
QMenu {{
    background-color: {p.SURFACE};
    color: {p.INK};
    border: 1px solid {p.BORDER_SOFT};
    border-radius: 6px;
    padding: 4px;
    font-family: {theme.FONT_SANS};
    font-size: 9pt;
}}
QMenu::item {{
    padding: 6px 14px;
    border-radius: 4px;
}}
QMenu::item:selected {{
    background-color: {p.TONAL};
    color: {p.INK};
}}
QMenu::separator {{
    height: 1px;
    background-color: {p.BORDER_SOFT};
    margin: 4px 6px;
}}
"""


def load_tray_icon() -> QIcon:
    if LOGO_PATH.is_file():
        icon = QIcon(str(LOGO_PATH))
        if not icon.isNull():
            return icon
    return QApplication.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon)


class TrayApp(QObject):
    """Thin Qt adapter: displays presenter output and emits signals; never decides. Owner: SV-UI · Task: T-016"""

    open_view = Signal(str)
    child_request_submitted = Signal(object)
    lock_screen_shown = Signal(int)

    def __init__(
        self,
        tr: Translator,
        presenter: TrayPresenter,
        prefs: PrefsStore,
        parent: QObject | None = None,
        on_lock: Callable[[], object] | None = None,
    ) -> None:
        super().__init__(parent)
        self.tr, self.presenter, self.prefs = tr, presenter, prefs
        self._on_lock = on_lock
        self.today_presenter = TodayPresenter(tr)
        self.rules_presenter = RulesPresenter(tr)
        self.changes_presenter = ChangesPresenter(tr)
        self._rules_wait_timer = QTimer(self)
        self._rules_wait_timer.setSingleShot(True)
        self._rules_wait_timer.setInterval(RULES_WAIT_TIMEOUT_MS)
        self._rules_wait_timer.timeout.connect(self._on_rules_wait_timeout)
        tray_icon = load_tray_icon()
        self.icon = QSystemTrayIcon(tray_icon, self)
        self.menu = QMenu()
        self.actions: dict[str, QAction] = {}
        self.lang_actions: dict[str, QAction] = {}
        self._build_menu()
        self.icon.setContextMenu(self.menu)
        self.popup = TrayPopup(
            on_view=self._emit_open_view,
            on_request=self._on_request_action,
            on_switch_lang=self.switch,
            on_switch_theme=self.switch_theme,
            app_icon=tray_icon,
        )
        self.blocked_window = BlockedWindow(BlockedPresenter(tr))
        self.blocked_window.wrong_block_clicked.connect(lambda subj: self.open_request("wrong_block", subj))
        self.grace_window = GraceWindow(GracePresenter(tr))
        # Display only: the service is told nothing and still locks when the 60 s are over (T-127).
        self.grace_window.done_clicked.connect(lambda: self.grace_window.set_minimized(True))
        self.grace_window.more_time_clicked.connect(lambda: self.open_request("more_time"))
        self.request_dialog = RequestDialog(RequestPresenter(tr))
        self.request_dialog.request_submitted.connect(self.child_request_submitted.emit)
        self.lock_window = LockScreenWindow(LockScreenPresenter(tr))
        self.lock_window.more_time_clicked.connect(lambda: self.open_request("more_time"))
        self.lock_window.switch_lang_clicked.connect(self.switch)
        self.lock_window.switch_theme_clicked.connect(self.switch_theme)
        self.lock_window.lock_shown.connect(self.lock_screen_shown.emit)
        self.icon.activated.connect(self._on_activated)
        self._theme_mode = self.prefs.load_theme()
        self._apply_active_theme()
        if (hints := QGuiApplication.styleHints()) is not None:
            hints.colorSchemeChanged.connect(lambda _s: self._on_system_theme_changed())
        tr.on_change(lambda _loc: self.retranslate())
        self.retranslate()

    def _build_menu(self) -> None:
        for name in VIEW_ACTIONS:
            act = self.menu.addAction("")
            act.triggered.connect(lambda _checked=False, n=name: self._on_menu_view(n))
            self.actions[name] = act
        self.menu.addSeparator()
        for name in REQUEST_ACTIONS:
            act = self.menu.addAction("")
            act.triggered.connect(lambda _checked=False, n=name: self._on_request_action(n))
            self.actions[name] = act
        self.menu.addSeparator()
        self.lang_menu = self.menu.addMenu("")
        self.lang_group = QActionGroup(self.lang_menu)
        for code in LANGS:
            act = self.lang_menu.addAction("")
            act.setCheckable(True)
            self.lang_group.addAction(act)
            act.triggered.connect(lambda _checked=False, c=code: self.switch(c))
            self.lang_actions[code] = act

    def _on_request_action(self, name: str) -> None:
        if name == "more_time" or name == "wrong_block":
            self.open_request(name)

    @property
    def lock_active(self) -> bool:
        """True while the OGK lock screen is holding the child's session."""
        return self.lock_window.presenter.active

    def open_request(self, kind: RequestKind, subject: str = "") -> None:
        """Open RequestDialog for the child; requests leave the tray only via child_request_submitted."""
        self.request_dialog.open_request(kind, subject)

    def on_disconnected(self) -> None:
        """Release local pending lock and dismiss overlay lock when the service bridge disconnects."""
        self.request_dialog.on_disconnected()
        self.lock_window.on_disconnected()

    def on_request_send_failed(self, kind: RequestKind) -> None:
        """Show inline retryable error when a submitted ChildRequest fails to send."""
        self.request_dialog.show_send_failed(kind)

    def _emit_open_view(self, name: str) -> None:
        if name == "rules" and not self.rules_presenter.loaded:
            self._rules_wait_timer.start()
        self.open_view.emit(name)

    def _on_rules_wait_timeout(self) -> None:
        if not self.rules_presenter.loaded:
            self.popup.refresh_rules(self.rules_presenter.mark_wait_timeout())

    def _on_menu_view(self, name: str) -> None:
        if name == "today":
            self.popup.show_today_near(self.icon.geometry())
        elif name == "rules":
            self.popup.show_rules_near(self.icon.geometry())
        elif name == "changes":
            self.popup.show_changes_near(self.icon.geometry())
        self._emit_open_view(name)

    def _on_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self.toggle_popup()

    def toggle_popup(self) -> None:
        self.popup.toggle_near(self.icon.geometry())

    def retranslate(self) -> None:
        labels = self.presenter.menu_labels()
        for name, act in self.actions.items():
            act.setText(labels[name])
        self.lang_menu.setTitle(labels["language"])
        for code, act in self.lang_actions.items():
            act.setText(labels[f"lang_{code}"])
            act.setChecked(code == self.tr.locale)
        self.icon.setToolTip(self.presenter.tooltip())
        self.popup.refresh(self.presenter.popup_snapshot())
        self.blocked_window.retranslate()
        self.popup.refresh_today(self.today_presenter.snapshot())
        self.popup.refresh_rules(self.rules_presenter.snapshot())
        self.popup.refresh_changes(self.changes_presenter.snapshot())
        self.grace_window.retranslate()
        self.request_dialog.retranslate()
        self.lock_window.retranslate()

    def _apply_active_theme(self) -> None:
        dark = theme.resolve_is_dark(self._theme_mode)
        menu_qss = _build_context_menu_stylesheet(theme.palette(dark))
        self.menu.setStyleSheet(menu_qss)
        self.lang_menu.setStyleSheet(menu_qss)
        self.popup.apply_theme(self._theme_mode, dark)
        self.blocked_window.apply_theme(dark)
        self.grace_window.apply_theme(dark)
        self.request_dialog.apply_theme(dark)
        self.lock_window.apply_theme(dark, self._theme_mode)

    def _on_system_theme_changed(self) -> None:
        if self._theme_mode == "system":
            self._apply_active_theme()

    def switch_theme(self, mode: str) -> None:
        """Persist and apply ``light``, ``dark``, or ``system`` across all tray windows."""
        if mode not in ("light", "dark", "system"):
            return
        self._theme_mode = mode
        self.prefs.save_theme(mode)
        self._apply_active_theme()

    def switch(self, code: str) -> None:
        self.tr.set_locale(code)
        self.prefs.save_locale(code)

    def handle(self, msg: object) -> None:
        if isinstance(msg, ipc.StatusUpdate):
            self.popup.refresh_today(self.today_presenter.update_status(msg))
        elif isinstance(msg, ipc.TodayReport):
            self.popup.refresh_today(self.today_presenter.update_report(msg))
        elif isinstance(msg, ipc.RulesSummary):
            self._rules_wait_timer.stop()
            self.popup.refresh_rules(self.rules_presenter.update(msg))
        elif isinstance(msg, ipc.PolicyChanges):
            self.popup.refresh_changes(self.changes_presenter.update(msg))
        effect = self.presenter.handle(msg)
        if effect is None:
            return
        if effect.tooltip is not None:
            self.icon.setToolTip(effect.tooltip)
        self.popup.refresh(self.presenter.popup_snapshot())
        if effect.toast is not None:
            displayed_in_dialog = (
                isinstance(msg, ipc.RequestUpdate)
                and self.request_dialog.isVisible()
                and msg.kind == self.request_dialog.presenter.kind
            )
            if not displayed_in_dialog:
                self.icon.showMessage(*effect.toast, self.icon.icon())
        if effect.blocked is not None:
            self.blocked_window.open_decision(effect.blocked)
        if effect.grace is not None:
            self.blocked_window.dismiss()
            self.grace_window.start(effect.grace)
        if effect.close_grace:
            self.blocked_window.dismiss()
            self.grace_window.dismiss()
        if effect.request_update is not None:
            self.request_dialog.show_update(effect.request_update)
            self.lock_window.show_request_update(effect.request_update)
        if effect.show_lock_screen is not None:
            self.lock_window.show_lock(effect.show_lock_screen)
        if effect.clear_lock_screen is not None:
            self.lock_window.clear_lock(effect.clear_lock_screen)
        if effect.lock_workstation and self._on_lock is not None:
            self._on_lock()

    def show(self) -> None:
        self.icon.show()
