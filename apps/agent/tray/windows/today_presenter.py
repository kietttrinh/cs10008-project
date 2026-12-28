"""TodayPresenter: pure-Python daily usage breakdown and VI/EN formatting for the Today tab.

Owner: SV-UI · Task: T-042
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc

NO_POLICY_QUOTA_SEC = 10**9

ALL_CATEGORIES: tuple[str, ...] = (
    "education",
    "entertainment",
    "social",
    "games",
    "adult",
    "uncategorized",
)

_CATEGORY_ICONS: dict[str, str] = {
    "education": "book-open",
    "entertainment": "clapperboard",
    "social": "message-circle",
    "games": "gamepad-2",
    "adult": "info",
    "uncategorized": "globe",
}


@dataclass(frozen=True)
class TodayCategoryRow:
    """One category card in the Today usage breakdown. Owner: SV-UI · Task: T-042"""

    category: str
    icon_glyph: str
    label: str
    subjects_text: str
    usage_text: str
    note_text: str
    progress_pct: int
    has_budget: bool
    used_sec: int
    show_bar: bool = True


@dataclass(frozen=True)
class TodaySnapshot:
    """Immutable translated view state for the Today tab. Owner: SV-UI · Task: T-042"""

    title: str
    summary_text: str
    remaining_text: str
    used_pct: int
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

    def _aggregate_budgets(self) -> dict[str, int]:
        if self.status is None:
            return {}
        out: dict[str, int] = {}
        for raw_cat, sec in self.status.budgets.items():
            cat = raw_cat if raw_cat in _CATEGORY_ICONS else "uncategorized"
            out[cat] = min(out[cat], sec) if cat in out else sec
        return out

    def _build_row(
        self,
        cat: str,
        used_sec: int,
        subjects: list[str],
        total_sec: int,
        left_sec: int | None,
    ) -> TodayCategoryRow:
        has_report = self.report is not None
        used_min = round(used_sec / 60)
        if left_sec is not None:
            left_min = math.ceil(left_sec / 60)
            usage_text = (
                self.tr.t("today.used_and_left", used=used_min, left=left_min)
                if has_report
                else self.tr.t("today.budget_left", count=left_min)
            )
            if left_sec == 0:
                pct, show_bar = 100, True
            elif has_report:
                pct = min(100, max(0, round(used_sec * 100 / max(total_sec, 1)))) if used_sec > 0 else 0
                show_bar = True
            else:
                pct, show_bar = 0, False
        else:
            usage_text = self.tr.t("today.minutes", count=used_min)
            pct = min(100, max(0, round(used_sec * 100 / max(total_sec, 1)))) if used_sec > 0 else 0
            show_bar = has_report
        note_text = self.tr.t("today.note.great_study") if cat == "education" and used_sec > 0 else ""
        subjects_text = "" if cat == "adult" else ", ".join(subjects[:4])
        return TodayCategoryRow(
            category=cat,
            icon_glyph=_CATEGORY_ICONS[cat],
            label=self.tr.t(f"category.{cat}"),
            subjects_text=subjects_text,
            usage_text=usage_text,
            note_text=note_text,
            progress_pct=pct,
            has_budget=left_sec is not None,
            used_sec=used_sec,
            show_bar=show_bar,
        )

    def snapshot(self) -> TodaySnapshot:
        """Build a freshly translated snapshot in the active locale (fixed category order)."""
        secs, subjects, total_sec = self._aggregate_items()
        budgets = self._aggregate_budgets()
        rows: list[TodayCategoryRow] = []
        for cat in ALL_CATEGORIES:
            left_sec = budgets.get(cat)
            if cat == "adult" and secs[cat] == 0 and left_sec is None:
                continue
            rows.append(self._build_row(cat, secs[cat], subjects[cat], total_sec, left_sec))

        if self.status is not None and self.status.quota_sec < NO_POLICY_QUOTA_SEC:
            rem_min = math.ceil(self.status.remaining_sec / 60)
            quota_min = self.status.quota_sec // 60
            used_min = max(0, quota_min - rem_min)
            summary = self.tr.t("tray.popup.used_of_quota", used=used_min, quota=quota_min)
            remaining = self.tr.t("tray.tooltip.remaining", count=rem_min)
            used_pct = min(100, max(0, round(used_min * 100 / quota_min))) if quota_min > 0 else 0
        else:
            summary = self.tr.t("common.loading")
            remaining = ""
            used_pct = 0

        return TodaySnapshot(
            title=self.tr.t("tray.menu.today"),
            summary_text=summary,
            remaining_text=remaining,
            used_pct=used_pct,
            empty_text=self.tr.t("today.empty"),
            has_items=bool(self.report and self.report.items) or bool(budgets),
            back_label=self.tr.t("common.back"),
            rows=tuple(rows),
        )
