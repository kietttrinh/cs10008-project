"""TodayPresenter: pure-Python 6-category daily usage aggregation and VI/EN i18n state.

Owner: SV-UI · Task: T-042
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc

ALL_CATEGORIES: tuple[str, ...] = (
    "education",
    "entertainment",
    "social",
    "games",
    "adult",
    "uncategorized",
)

_CATEGORY_ICONS: dict[str, str] = {
    "education": "📚",
    "entertainment": "🎬",
    "social": "💬",
    "games": "🎮",
    "adult": "🛡️",
    "uncategorized": "🌐",
}


@dataclass(frozen=True)
class TodayCategoryRow:
    """Immutable view model for one category row in the Today tab. Owner: SV-UI · Task: T-042"""

    category: str
    icon_glyph: str
    label: str
    subjects_text: str
    usage_text: str
    note_text: str
    progress_pct: int
    has_budget: bool
    used_sec: int


@dataclass(frozen=True)
class TodaySnapshot:
    """Immutable translated view state for the Today tab. Owner: SV-UI · Task: T-042"""

    title: str
    summary_text: str
    remaining_text: str
    remaining_pct: int
    empty_text: str
    has_items: bool
    back_label: str
    rows: tuple[TodayCategoryRow, ...]


class TodayPresenter:
    """Display-only daily usage aggregator; never alters quotas or logs. Owner: SV-UI · Task: T-042"""

    def __init__(self, tr: Translator) -> None:
        self.tr = tr
        self.status: ipc.StatusUpdate | None = None
        self.report: ipc.TodayReport | None = None

    def update_status(self, msg: ipc.StatusUpdate) -> TodaySnapshot:
        """Store latest quota/budget status and return refreshed snapshot."""
        self.status = msg
        return self.snapshot()

    def update_report(self, msg: ipc.TodayReport) -> TodaySnapshot:
        """Store latest TodayReport items and return refreshed snapshot."""
        self.report = msg
        return self.snapshot()

    def _aggregate_items(self) -> tuple[dict[str, int], dict[str, list[str]], int]:
        secs: dict[str, int] = {cat: 0 for cat in ALL_CATEGORIES}
        subjects: dict[str, list[str]] = {cat: [] for cat in ALL_CATEGORIES}
        if self.report is None:
            return secs, subjects, 0
        for item in self.report.items:
            cat = item.category if item.category in secs else "uncategorized"
            secs[cat] += item.seconds
            if item.subject and item.subject not in subjects[cat]:
                subjects[cat].append(item.subject)
        return secs, subjects, sum(secs.values())

    def _build_row(self, cat: str, used_sec: int, subjects: list[str], total_sec: int) -> TodayCategoryRow:
        used_min = round(used_sec / 60)
        budgets = self.status.budgets if self.status is not None else {}
        left_sec = budgets.get(cat)
        if left_sec is not None:
            limit_min = round((used_sec + left_sec) / 60)
            left_min = round(left_sec / 60)
            usage_text = self.tr.t("today.used_of_budget", used=used_min, limit=limit_min, left=left_min)
            pct = min(100, max(0, round(used_sec * 100 / max(used_sec + left_sec, 1))))
        else:
            usage_text = self.tr.t("today.minutes", count=used_min)
            pct = min(100, max(0, round(used_sec * 100 / max(total_sec, 1)))) if used_sec > 0 else 0
        note_text = self.tr.t("today.note.great_study") if cat == "education" and used_sec > 0 else ""
        return TodayCategoryRow(
            category=cat,
            icon_glyph=_CATEGORY_ICONS[cat],
            label=self.tr.t(f"category.{cat}"),
            subjects_text=", ".join(subjects[:4]),
            usage_text=usage_text,
            note_text=note_text,
            progress_pct=pct,
            has_budget=left_sec is not None,
            used_sec=used_sec,
        )

    def snapshot(self) -> TodaySnapshot:
        """Build a freshly translated snapshot in the active locale."""
        secs, subjects, total_sec = self._aggregate_items()
        budgets = self.status.budgets if self.status is not None else {}
        rows = [self._build_row(cat, secs[cat], subjects[cat], total_sec) for cat in ALL_CATEGORIES]
        rows.sort(key=lambda r: (r.used_sec == 0 and not r.has_budget, -r.used_sec))

        if self.status is not None:
            rem_min = math.ceil(self.status.remaining_sec / 60)
            quota_min = self.status.quota_sec // 60
            used_min = max(0, quota_min - rem_min)
            summary = self.tr.t("tray.popup.used_of_quota", used=used_min, quota=quota_min)
            remaining = self.tr.t("tray.tooltip.remaining", count=rem_min)
            rem_pct = (
                min(100, max(0, round(self.status.remaining_sec * 100 / self.status.quota_sec)))
                if self.status.quota_sec > 0
                else 0
            )
        else:
            summary = self.tr.t("common.loading")
            remaining = ""
            rem_pct = 100

        return TodaySnapshot(
            title=self.tr.t("tray.menu.today"),
            summary_text=summary,
            remaining_text=remaining,
            remaining_pct=rem_pct,
            empty_text=self.tr.t("today.empty"),
            has_items=bool(self.report and self.report.items) or bool(budgets),
            back_label=self.tr.t("common.back"),
            rows=tuple(rows),
        )
