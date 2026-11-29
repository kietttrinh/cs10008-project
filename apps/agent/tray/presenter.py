"""TrayPresenter: turns service messages into tooltip/toast/popup/menu texts. No Qt here so CI can test it.

Owner: SV-UI · Task: T-016, T-070
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc

MENU_KEYS: dict[str, str] = {
    "today": "tray.menu.today",
    "rules": "tray.menu.rules",
    "changes": "tray.menu.changes",
    "more_time": "tray.menu.more_time",
    "wrong_block": "tray.menu.wrong_block",
    "language": "tray.menu.language",
    "lang_vi": "lang.vi",
    "lang_en": "lang.en",
}

PHASE_BADGES: dict[str, tuple[str, str]] = {
    "IDLE": ("🌙", "tray.phase.idle"),
    "ACTIVE": ("🟢", "tray.phase.active"),
    "WARNING": ("⏳", "tray.phase.warning"),
    "GRACE": ("💾", "tray.phase.grace"),
    "LOCKED": ("🔒", "tray.phase.locked"),
    "SUSPENDED_NO_UI": ("⏸", "tray.phase.suspended_no_ui"),
}


@dataclass(frozen=True)
class TrayEffect:
    """What the Qt layer must show. Owner: SV-UI · Task: T-016"""

    tooltip: str | None = None
    toast: tuple[str, str] | None = None


@dataclass(frozen=True)
class PopupSnapshot:
    """Immutable view state for the left-click flyout popup. Owner: SV-UI · Task: T-016"""

    app_name: str
    phase: str
    phase_badge: str
    headline: str
    subtext: str
    remaining_pct: int
    locale: str
    labels: dict[str, str]


class TrayPresenter:
    """Display-only state; never locks, unlocks or adds time. Owner: SV-UI · Task: T-016"""

    def __init__(self, tr: Translator) -> None:
        self.tr = tr
        self.phase = "IDLE"
        self.has_status = False
        self.remaining_sec = 0
        self.quota_sec = 0
        self.started_shown = False

    def tooltip(self) -> str:
        return self.tr.t("tray.tooltip.remaining", count=math.ceil(self.remaining_sec / 60))

    def handle(self, msg: object) -> TrayEffect | None:
        if isinstance(msg, ipc.StatusUpdate):
            return self._on_status(msg)
        if isinstance(msg, ipc.Warn):
            return TrayEffect(toast=(self.tr.t("app.name"), self.tr.t("warn.minutes_left", count=msg.minutes_left)))
        return None  # ShowBlocked/GraceStart/LockNow/TodayReport/RequestUpdate: windows come in later tasks

    def _on_status(self, msg: ipc.StatusUpdate) -> TrayEffect:
        self.phase, self.has_status = msg.phase, True
        self.remaining_sec, self.quota_sec = msg.remaining_sec, msg.quota_sec
        toast = None
        if not self.started_shown:
            self.started_shown = True
            toast = (self.tr.t("app.name"), self.tr.t("tray.started", quota=msg.quota_sec // 60))
        return TrayEffect(tooltip=self.tooltip(), toast=toast)

    def menu_labels(self) -> dict[str, str]:
        return {name: self.tr.t(key) for name, key in MENU_KEYS.items()}

    def popup_snapshot(self) -> PopupSnapshot:
        emoji, key = PHASE_BADGES.get(self.phase, PHASE_BADGES["IDLE"])
        remaining_min = math.ceil(self.remaining_sec / 60)
        quota_min = self.quota_sec // 60
        subtext = (
            self.tr.t("tray.popup.used_of_quota", used=max(0, quota_min - remaining_min), quota=quota_min)
            if self.has_status
            else self.tr.t("common.loading")
        )
        pct = (
            100
            if not self.has_status
            else (min(100, max(0, round(self.remaining_sec * 100 / self.quota_sec))) if self.quota_sec > 0 else 0)
        )
        return PopupSnapshot(
            app_name=self.tr.t("app.name"),
            phase=self.phase,
            phase_badge=f"{emoji} {self.tr.t(key)}",
            headline=self.tooltip(),
            subtext=subtext,
            remaining_pct=pct,
            locale=self.tr.locale,
            labels=self.menu_labels(),
        )
