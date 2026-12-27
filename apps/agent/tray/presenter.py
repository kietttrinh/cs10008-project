"""TrayPresenter: turns service messages into tooltip/toast/popup/menu texts. No Qt here so CI can test it.

Owner: SV-UI · Task: T-016, T-070
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc

from tray.windows.request_presenter import format_update_message

NO_POLICY_QUOTA_SEC = 10**9

MENU_KEYS: dict[str, str] = {
    "today": "tray.menu.today",
    "rules": "tray.menu.rules",
    "changes": "tray.menu.changes",
    "more_time": "tray.menu.more_time",
    "wrong_block": "tray.menu.wrong_block",
    "language": "tray.menu.language",
    "lang_vi": "lang.vi",
    "lang_en": "lang.en",
    "lang_short_vi": "tray.lang_code.vi",
    "lang_short_en": "tray.lang_code.en",
    "theme_menu": "tray.theme.menu",
    "theme_light": "tray.theme.light",
    "theme_dark": "tray.theme.dark",
    "theme_system": "tray.theme.system",
}

PHASE_BADGES: dict[str, tuple[str, str]] = {
    "IDLE": ("moon", "tray.phase.idle"),
    "ACTIVE": ("circle-dot", "tray.phase.active"),
    "WARNING": ("hourglass", "tray.phase.warning"),
    "GRACE": ("save", "tray.phase.grace"),
    "LOCKED": ("lock", "tray.phase.locked"),
    "SUSPENDED_NO_UI": ("pause", "tray.phase.suspended_no_ui"),
}

PLAY_CATEGORIES = frozenset({"games", "entertainment", "social"})
SEGMENT_META: tuple[tuple[str, str, str, str], ...] = (
    ("study", "book-open", "tray.segment.study", "tray.segment.study_limit"),
    ("play", "gamepad-2", "tray.segment.play", "tray.segment.play_limit"),
    ("other", "globe", "tray.segment.other", "tray.segment.other_limit"),
)


@dataclass(frozen=True)
class TrayEffect:
    """What the Qt layer must show. Owner: SV-UI · Task: T-016, T-023, T-035, T-049"""

    tooltip: str | None = None
    toast: tuple[str, str] | None = None
    blocked: ipc.ShowBlocked | None = None
    grace: ipc.GraceStart | None = None
    close_grace: bool = False
    request_update: ipc.RequestUpdate | None = None
    lock_workstation: bool = False
    show_lock_screen: ipc.ShowLockScreen | None = None
    clear_lock_screen: ipc.ClearLockScreen | None = None


@dataclass(frozen=True)
class BarSegment:
    """One slice of the daily time breakdown bar. Owner: SV-UI · Task: T-016, T-073"""

    kind: str
    label: str
    minutes: int
    limit_minutes: int | None
    permille: int
    icon_name: str = ""


@dataclass(frozen=True)
class PopupSnapshot:
    """Immutable view state for the left-click flyout popup. Owner: SV-UI · Task: T-016, T-073"""

    app_name: str
    phase: str
    phase_badge: str
    headline: str
    subtext: str
    remaining_pct: int
    locale: str
    labels: dict[str, str]
    segments: tuple[BarSegment, ...] = ()
    remaining_label: str = ""
    budget_labels: tuple[str, ...] = ()
    phase_icon: str = "circle-dot"


class TrayPresenter:
    """Display-only state; never locks, unlocks or adds time. Owner: SV-UI · Task: T-016"""

    def __init__(self, tr: Translator) -> None:
        self.tr = tr
        self.phase = "IDLE"
        self.has_status = False
        self.has_today = False
        self.remaining_sec = 0
        self.quota_sec = 0
        self.budgets: dict[str, int] = {}
        self.study_sec = 0
        self.play_sec = 0
        self.other_sec = 0
        self.started_shown = False

    def _has_real_policy(self) -> bool:
        return self.has_status and self.quota_sec < NO_POLICY_QUOTA_SEC

    def tooltip(self) -> str:
        if not self._has_real_policy():
            return self.tr.t("common.loading")
        return self.tr.t("tray.tooltip.remaining", count=math.ceil(self.remaining_sec / 60))

    def handle(self, msg: object) -> TrayEffect | None:
        if isinstance(msg, ipc.StatusUpdate):
            return self._on_status(msg)
        if isinstance(msg, ipc.TodayReport):
            return self._on_today(msg)
        if isinstance(msg, ipc.Warn):
            return TrayEffect(toast=(self.tr.t("app.name"), self.tr.t("warn.minutes_left", count=msg.minutes_left)))
        if isinstance(msg, ipc.ShowBlocked):
            if self.phase in ("GRACE", "LOCKED"):
                return None
            return TrayEffect(blocked=msg)
        if isinstance(msg, ipc.GraceStart):
            self.phase = "GRACE"
            return TrayEffect(grace=msg)
        if isinstance(msg, ipc.LockNow):
            self.phase = "LOCKED"
            return TrayEffect(close_grace=True, lock_workstation=True)
        if isinstance(msg, ipc.ShowLockScreen):
            self.phase = "LOCKED"
            return TrayEffect(close_grace=True, show_lock_screen=msg)
        if isinstance(msg, ipc.ClearLockScreen):
            if self.phase == "LOCKED":
                self.phase = "IDLE"
            return TrayEffect(close_grace=True, clear_lock_screen=msg)
        if isinstance(msg, ipc.RequestUpdate):
            toast = (self.tr.t("app.name"), format_update_message(self.tr, msg)) if msg.status != "pending" else None
            return TrayEffect(toast=toast, request_update=msg)
        return None

    def _on_status(self, msg: ipc.StatusUpdate) -> TrayEffect:
        was_grace = self.phase == "GRACE"
        self.phase, self.has_status = msg.phase, True
        self.remaining_sec, self.quota_sec = msg.remaining_sec, msg.quota_sec
        self.budgets = dict(msg.budgets)
        toast = None
        if msg.quota_sec < NO_POLICY_QUOTA_SEC and not self.started_shown:
            self.started_shown = True
            toast = (self.tr.t("app.name"), self.tr.t("tray.started", quota=msg.quota_sec // 60))
        return TrayEffect(tooltip=self.tooltip(), toast=toast, close_grace=was_grace and msg.phase != "GRACE")

    def _on_today(self, msg: ipc.TodayReport) -> TrayEffect:
        self.has_today = True
        study = play = other = 0
        for item in msg.items:
            if item.category == "education":
                study += item.seconds
            elif item.category in PLAY_CATEGORIES:
                play += item.seconds
            else:
                other += item.seconds
        self.study_sec, self.play_sec, self.other_sec = study, play, other
        return TrayEffect()

    def menu_labels(self) -> dict[str, str]:
        return {name: self.tr.t(key) for name, key in MENU_KEYS.items()}

    def _build_segments(self) -> tuple[BarSegment, ...]:
        if not self.has_today:
            return ()
        secs = (self.study_sec, self.play_sec, self.other_sec)
        cat_sum = sum(secs)
        if cat_sum <= 0:
            return ()
        bar_total = max(self.quota_sec, cat_sum + self.remaining_sec, 1) if self._has_real_policy() else cat_sum
        out: list[BarSegment] = []
        for (kind, icon_name, key, _limit_key), sec in zip(SEGMENT_META, secs, strict=True):
            mins = round(sec / 60)
            text = self.tr.t(key, minutes=mins)
            permille = min(1000, round(sec * 1000 / bar_total)) if sec > 0 else 0
            out.append(
                BarSegment(
                    kind=kind,
                    label=text,
                    minutes=mins,
                    limit_minutes=None,
                    permille=permille,
                    icon_name=icon_name,
                )
            )
        return tuple(out)

    def _build_budget_labels(self) -> tuple[str, ...]:
        if not self._has_real_policy():
            return ()
        return tuple(
            self.tr.t("tray.budget_left", category=self.tr.t(f"category.{cat}"), minutes=math.ceil(sec / 60))
            for cat, sec in self.budgets.items()
        )

    def popup_snapshot(self) -> PopupSnapshot:
        icon_name, key = PHASE_BADGES.get(self.phase, PHASE_BADGES["IDLE"])
        has_policy = self._has_real_policy()
        remaining_min = math.ceil(self.remaining_sec / 60) if has_policy else 0
        quota_min = self.quota_sec // 60 if has_policy else 0
        subtext = (
            self.tr.t("tray.popup.used_of_quota", used=max(0, quota_min - remaining_min), quota=quota_min)
            if has_policy
            else self.tr.t("common.loading")
        )
        pct = (
            100
            if not has_policy
            else (min(100, max(0, round(self.remaining_sec * 100 / self.quota_sec))) if self.quota_sec > 0 else 0)
        )
        return PopupSnapshot(
            app_name=self.tr.t("app.name"),
            phase=self.phase,
            phase_badge=self.tr.t(key),
            headline=self.tooltip(),
            subtext=subtext,
            remaining_pct=pct,
            locale=self.tr.locale,
            labels=self.menu_labels(),
            segments=self._build_segments(),
            remaining_label=self.tr.t("tray.segment.remaining", minutes=remaining_min) if has_policy else "",
            budget_labels=self._build_budget_labels(),
            phase_icon=icon_name,
        )
