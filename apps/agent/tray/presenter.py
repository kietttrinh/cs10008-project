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

PLAY_CATEGORIES = frozenset({"games", "entertainment", "social"})
SEGMENT_META: tuple[tuple[str, str, str, str], ...] = (
    ("study", "📚", "tray.segment.study", "tray.segment.study_limit"),
    ("play", "🎮", "tray.segment.play", "tray.segment.play_limit"),
    ("other", "🌐", "tray.segment.other", "tray.segment.other_limit"),
)


@dataclass(frozen=True)
class TrayEffect:
    """What the Qt layer must show. Owner: SV-UI · Task: T-016, T-035"""

    tooltip: str | None = None
    toast: tuple[str, str] | None = None
    blocked: ipc.ShowBlocked | None = None
    """What the Qt layer must show. Owner: SV-UI · Task: T-016, T-023"""
    grace: ipc.GraceStart | None = None
    close_grace: bool = False


@dataclass(frozen=True)
class BarSegment:
    """One slice of the daily time breakdown bar. Owner: SV-UI · Task: T-016"""

    kind: str
    label: str
    minutes: int
    limit_minutes: int | None
    permille: int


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
    segments: tuple[BarSegment, ...] = ()
    remaining_label: str = ""


class TrayPresenter:
    """Display-only state; never locks, unlocks or adds time. Owner: SV-UI · Task: T-016"""

    def __init__(self, tr: Translator) -> None:
        self.tr = tr
        self.phase = "IDLE"
        self.has_status = False
        self.remaining_sec = 0
        self.quota_sec = 0
        self.budgets: dict[str, int] = {}
        self.study_sec = 0
        self.play_sec = 0
        self.other_sec = 0
        self.started_shown = False

    def tooltip(self) -> str:
        return self.tr.t("tray.tooltip.remaining", count=math.ceil(self.remaining_sec / 60))

    def handle(self, msg: object) -> TrayEffect | None:
        if isinstance(msg, ipc.StatusUpdate):
            return self._on_status(msg)
        if isinstance(msg, ipc.TodayReport):
            return self._on_today(msg)
        if isinstance(msg, ipc.Warn):
            return TrayEffect(toast=(self.tr.t("app.name"), self.tr.t("warn.minutes_left", count=msg.minutes_left)))
        if isinstance(msg, ipc.ShowBlocked):
            return TrayEffect(blocked=msg)
        return None  # GraceStart/LockNow/RequestUpdate: windows come in other tasks
        if isinstance(msg, ipc.GraceStart):
            self.phase = "GRACE"
            return TrayEffect(grace=msg)
        if isinstance(msg, ipc.LockNow):
            self.phase = "LOCKED"
            return TrayEffect(close_grace=True)
        return None  # ShowBlocked/RequestUpdate: windows come in later tasks

    def _on_status(self, msg: ipc.StatusUpdate) -> TrayEffect:
        self.phase, self.has_status = msg.phase, True
        self.remaining_sec, self.quota_sec = msg.remaining_sec, msg.quota_sec
        self.budgets = dict(msg.budgets)
        toast = None
        if not self.started_shown:
            self.started_shown = True
            toast = (self.tr.t("app.name"), self.tr.t("tray.started", quota=msg.quota_sec // 60))
        return TrayEffect(tooltip=self.tooltip(), toast=toast)

    def _on_today(self, msg: ipc.TodayReport) -> TrayEffect:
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

    def _budget_left_sec(self, kind: str) -> int | None:
        if kind == "study":
            return self.budgets.get("education")
        if kind == "play":
            vals = [v for k, v in self.budgets.items() if k in PLAY_CATEGORIES]
            return sum(vals) if vals else None
        vals = [v for k, v in self.budgets.items() if k != "education" and k not in PLAY_CATEGORIES]
        return sum(vals) if vals else None

    def _build_segments(self) -> tuple[BarSegment, ...]:
        cat_sum = self.study_sec + self.play_sec + self.other_sec
        used_sec = max(0, self.quota_sec - self.remaining_sec) if self.has_status else cat_sum
        secs = (
            (0, 0, used_sec)
            if cat_sum == 0
            else (self.study_sec, self.play_sec, self.other_sec + max(0, used_sec - cat_sum))
        )
        bar_total = max(self.quota_sec, sum(secs) + self.remaining_sec, 1)
        out: list[BarSegment] = []
        for (kind, emoji, key, limit_key), sec in zip(SEGMENT_META, secs, strict=True):
            mins = round(sec / 60)
            left_sec = self._budget_left_sec(kind)
            limit_mins = round((sec + left_sec) / 60) if left_sec is not None else None
            text = (
                self.tr.t(limit_key, used=mins, limit=limit_mins)
                if limit_mins is not None
                else self.tr.t(key, minutes=mins)
            )
            permille = min(1000, round(sec * 1000 / bar_total)) if sec > 0 else 0
            out.append(
                BarSegment(
                    kind=kind, label=f"{emoji} {text}", minutes=mins, limit_minutes=limit_mins, permille=permille
                )
            )
        return tuple(out)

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
            segments=self._build_segments(),
            remaining_label=f"⚪ {self.tr.t('tray.segment.remaining', minutes=remaining_min)}",
        )
