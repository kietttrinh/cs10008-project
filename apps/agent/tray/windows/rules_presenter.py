"""RulesPresenter: pure-Python NT5/NT4 formatting for the "My parents' rules" tray tab.

Owner: SV-UI · Task: T-115
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, tzinfo

from ogk_core.domain.schedule import MINUTES_PER_DAY, Schedule
from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc

_TIME_FORMAT = "yyyy-MM-dd HH:mm"
_MAX_SUBJECT_DISPLAY = 60

ALL_CATEGORIES: tuple[str, ...] = (
    "education",
    "entertainment",
    "social",
    "games",
    "adult",
    "uncategorized",
)
_KNOWN_CATEGORIES = frozenset(ALL_CATEGORIES)

_CATEGORY_ICONS: dict[str, str] = {
    "education": "book-open",
    "entertainment": "film",
    "social": "message-circle",
    "games": "gamepad-2",
    "adult": "info",
    "uncategorized": "globe",
}


def _elide(text: str, max_len: int = _MAX_SUBJECT_DISPLAY) -> str:
    return text if len(text) <= max_len else f"{text[: max_len - 1]}…"


def _fmt_hhmm(minutes: int) -> str:
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


@dataclass(frozen=True)
class ScheduleDayRow:
    """One day's allowed time window summary. Owner: SV-UI · Task: T-115"""

    day_label: str
    hours_text: str


@dataclass(frozen=True)
class CategoryRuleRow:
    """One category verdict and optional daily budget row. Owner: SV-UI · Task: T-115"""

    category: str
    icon_glyph: str
    label: str
    verdict_code: str
    verdict_label: str
    budget_text: str


@dataclass(frozen=True)
class ItemRuleRow:
    """One website or app rule row. Owner: SV-UI · Task: T-115"""

    subject: str
    category_label: str
    verdict_code: str
    verdict_label: str


@dataclass(frozen=True)
class RulesSnapshot:
    """Immutable translated view state for RulesView. Owner: SV-UI · Task: T-115"""

    title: str
    back_label: str
    has_rules: bool
    empty_text: str
    meta_text: str
    quota_heading: str
    weekday_quota_text: str
    weekend_quota_text: str
    schedule_heading: str
    schedule_rows: tuple[ScheduleDayRow, ...]
    categories_heading: str
    category_rows: tuple[CategoryRuleRow, ...]
    safesearch_heading: str
    safesearch_value: str
    sites_heading: str
    site_rows: tuple[ItemRuleRow, ...]
    sites_hidden_text: str
    apps_heading: str
    app_rows: tuple[ItemRuleRow, ...]
    apps_hidden_text: str
    items_empty_text: str


class RulesPresenter:
    """Display-only presenter for RulesSummary; never edits or enforces rules. Owner: SV-UI · Task: T-115"""

    def __init__(self, tr: Translator, *, display_tz: tzinfo | None = None) -> None:
        self.tr = tr
        self._display_tz = display_tz
        self.loaded: bool = False
        self.timed_out: bool = False
        self._summary: ipc.RulesSummary | None = None

    def update(self, msg: ipc.RulesSummary) -> RulesSnapshot:
        """Store latest RulesSummary and return refreshed translated snapshot."""
        self.loaded = True
        self.timed_out = False
        self._summary = msg
        return self.snapshot()

    def mark_wait_timeout(self) -> RulesSnapshot:
        """Switch empty state from Loading to a calm waiting note if no reply arrived."""
        if not self.loaded:
            self.timed_out = True
        return self.snapshot()

    def _to_local(self, ts: datetime) -> datetime:
        try:
            return ts.astimezone(self._display_tz)
        except (OverflowError, OSError, ValueError):
            return ts

    def _decode_schedule(self, msg: ipc.RulesSummary) -> tuple[ScheduleDayRow, ...]:
        try:
            weekday_sched = Schedule.from_b64(msg.weekday_b64)
            weekend_sched = Schedule.from_b64(msg.weekend_b64)
        except ValueError:
            return ()
        rows: list[ScheduleDayRow] = []
        for day in range(7):
            sched = weekday_sched if day < 5 else weekend_sched
            ranges = sched.open_ranges(day)
            if not ranges:
                hours = self.tr.t("rules.schedule.closed")
            elif ranges == [(0, MINUTES_PER_DAY)]:
                hours = self.tr.t("rules.schedule.all_day")
            else:
                hours = ", ".join(f"{_fmt_hhmm(start)}–{_fmt_hhmm(end)}" for start, end in ranges)
            rows.append(ScheduleDayRow(day_label=self.tr.t(f"changes.day.{day}"), hours_text=hours))
        return tuple(rows)

    def _build_categories(self, msg: ipc.RulesSummary) -> tuple[CategoryRuleRow, ...]:
        rows: list[CategoryRuleRow] = []
        for cat in ALL_CATEGORIES:
            verdict = msg.category_verdicts.get(cat, "allow")
            budget = msg.category_budgets.get(cat)
            budget_text = (
                self.tr.t("rules.category.limit_min", minutes=budget)
                if budget is not None
                else self.tr.t("rules.category.no_limit")
            )
            rows.append(
                CategoryRuleRow(
                    category=cat,
                    icon_glyph=_CATEGORY_ICONS[cat],
                    label=self.tr.t(f"category.{cat}"),
                    verdict_code=verdict,
                    verdict_label=self.tr.t(f"rules.verdict.{verdict}"),
                    budget_text=budget_text,
                )
            )
        return tuple(rows)

    def _build_items(self, items: list[ipc.RuleItemView]) -> tuple[ItemRuleRow, ...]:
        rows: list[ItemRuleRow] = []
        for item in items:
            cat = item.category if item.category in _KNOWN_CATEGORIES else "uncategorized"
            rows.append(
                ItemRuleRow(
                    subject=_elide(item.subject),
                    category_label=self.tr.t(f"category.{cat}"),
                    verdict_code=item.verdict,
                    verdict_label=self.tr.t(f"rules.verdict.{item.verdict}"),
                )
            )
        return tuple(rows)

    def _empty_snapshot(self) -> RulesSnapshot:
        empty_key = "rules.waiting" if self.timed_out else "common.loading"
        return RulesSnapshot(
            title=self.tr.t("tray.menu.rules"),
            back_label=self.tr.t("common.back"),
            has_rules=False,
            empty_text=self.tr.t(empty_key),
            meta_text="",
            quota_heading=self.tr.t("rules.section.quota"),
            weekday_quota_text="",
            weekend_quota_text="",
            schedule_heading=self.tr.t("rules.section.schedule"),
            schedule_rows=(),
            categories_heading=self.tr.t("rules.section.categories"),
            category_rows=(),
            safesearch_heading=self.tr.t("rules.section.safesearch"),
            safesearch_value="",
            sites_heading=self.tr.t("rules.section.sites"),
            site_rows=(),
            sites_hidden_text="",
            apps_heading=self.tr.t("rules.section.apps"),
            app_rows=(),
            apps_hidden_text="",
            items_empty_text=self.tr.t("rules.items.empty"),
        )

    def snapshot(self) -> RulesSnapshot:
        """Build a freshly translated snapshot in the active locale."""
        if self._summary is None:
            return self._empty_snapshot()
        msg = self._summary
        actor = msg.set_by or self.tr.t("changes.actor.system")
        when = self.tr.dt(self._to_local(msg.updated_at), fmt=_TIME_FORMAT)
        sites_hidden = self.tr.t("rules.items.hidden", count=msg.sites_hidden) if msg.sites_hidden > 0 else ""
        apps_hidden = self.tr.t("rules.items.hidden", count=msg.apps_hidden) if msg.apps_hidden > 0 else ""
        return RulesSnapshot(
            title=self.tr.t("tray.menu.rules"),
            back_label=self.tr.t("common.back"),
            has_rules=True,
            empty_text="",
            meta_text=self.tr.t("rules.meta", actor=actor, time=when),
            quota_heading=self.tr.t("rules.section.quota"),
            weekday_quota_text=self.tr.t("rules.quota.weekday", minutes=msg.quota_weekday_min),
            weekend_quota_text=self.tr.t("rules.quota.weekend", minutes=msg.quota_weekend_min),
            schedule_heading=self.tr.t("rules.section.schedule"),
            schedule_rows=self._decode_schedule(msg),
            categories_heading=self.tr.t("rules.section.categories"),
            category_rows=self._build_categories(msg),
            safesearch_heading=self.tr.t("rules.section.safesearch"),
            safesearch_value=self.tr.t(f"changes.safesearch.{msg.safesearch}"),
            sites_heading=self.tr.t("rules.section.sites"),
            site_rows=self._build_items(msg.sites),
            sites_hidden_text=sites_hidden,
            apps_heading=self.tr.t("rules.section.apps"),
            app_rows=self._build_items(msg.apps),
            apps_hidden_text=apps_hidden,
            items_empty_text=self.tr.t("rules.items.empty"),
        )
