"""ChangesPresenter: pure-Python NT5 rule-change log formatting and VI/EN translation.

Owner: SV-UI · Task: T-077
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, tzinfo
from typing import TypeGuard

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc

_TIME_FORMAT = "dd/MM/yyyy HH:mm"


def _is_int(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _format_tz_label(dt: datetime) -> str:
    offset = dt.utcoffset()
    if offset is None:
        return "UTC"
    total_minutes = int(offset.total_seconds() // 60)
    if total_minutes == 0:
        return "UTC"
    sign = "+" if total_minutes > 0 else "-"
    hours, minutes = divmod(abs(total_minutes), 60)
    return f"UTC{sign}{hours}" if minutes == 0 else f"UTC{sign}{hours}:{minutes:02d}"


_KNOWN_CATEGORIES = frozenset({"education", "entertainment", "social", "games", "adult", "uncategorized"})
_KNOWN_DAY_TYPES = frozenset({"weekday", "weekend"})
_KNOWN_SAFESEARCH = frozenset({"strict", "moderate", "off"})

_ACTION_ICONS: dict[str, str] = {
    "policy.first_applied": "✨",
    "policy.quota_updated": "⏱",
    "policy.schedule_updated": "🗓",
    "policy.budget_updated": "🎯",
    "policy.domain_blocked": "🌐",
    "policy.domain_unblocked": "✅",
    "policy.app_blocked": "🧩",
    "policy.app_unblocked": "✅",
    "policy.category_blocked": "📂",
    "policy.category_unblocked": "✅",
    "policy.safesearch_updated": "🔍",
    "command.add_minutes": "⏰",
    "command.lock": "🔒",
    "command.unlock": "🔓",
}

_SIMPLE_ACTIONS: dict[str, str] = {
    "policy.first_applied": "changes.action.first_applied",
    "policy.schedule_updated": "changes.action.schedule_updated",
    "command.lock": "changes.action.lock",
    "command.unlock": "changes.action.unlock",
}

_TARGET_ACTIONS: dict[str, str] = {
    "policy.domain_blocked": "changes.action.domain_blocked",
    "policy.domain_unblocked": "changes.action.domain_unblocked",
    "policy.app_blocked": "changes.action.app_blocked",
    "policy.app_unblocked": "changes.action.app_unblocked",
}


@dataclass(frozen=True)
class ChangeRow:
    """One translated change entry for ChangesView. Owner: SV-UI · Task: T-077"""

    icon_glyph: str
    summary_text: str
    actor_text: str
    time_text: str
    detail_lines: tuple[str, ...] = ()


@dataclass(frozen=True)
class ChangeGroup:
    """One or more changes sharing the same (ts, actor_display) batch. Owner: SV-UI · Task: T-077"""

    group_key: str
    icon_glyph: str
    title_text: str
    actor_text: str
    time_text: str
    items: tuple[ChangeRow, ...]
    detail_lines: tuple[str, ...]


@dataclass(frozen=True)
class ChangesSnapshot:
    """Immutable translated view state for the Changes tab. Owner: SV-UI · Task: T-077"""

    title: str
    back_label: str
    empty_text: str
    expand_label: str
    collapse_label: str
    has_items: bool
    rows: tuple[ChangeRow, ...]
    groups: tuple[ChangeGroup, ...]


class ChangesPresenter:
    """Display-only rule-change history presenter; never edits rules or logs. Owner: SV-UI · Task: T-077"""

    def __init__(self, tr: Translator, *, display_tz: tzinfo | None = None) -> None:
        self.tr = tr
        self._display_tz = display_tz
        self.items: tuple[ipc.AuditItemView, ...] = ()

    def update(self, msg: ipc.PolicyChanges) -> ChangesSnapshot:
        """Store latest PolicyChanges list and return refreshed snapshot."""
        self.items = tuple(msg.items)
        return self.snapshot()

    def _category_label(self, raw: object) -> str | None:
        if not isinstance(raw, str) or not raw:
            return None
        return self.tr.t(f"category.{raw}") if raw in _KNOWN_CATEGORIES else raw

    def _format_quota(self, params: dict[str, str | int | bool | None]) -> str | None:
        day_type = params.get("day_type")
        from_min, to_min = params.get("from_min"), params.get("to_min")
        if not isinstance(day_type, str) or day_type not in _KNOWN_DAY_TYPES:
            return None
        if not _is_int(from_min) or not _is_int(to_min):
            return None
        return self.tr.t(
            "changes.action.quota_updated",
            day_type=self.tr.t(f"changes.day_type.{day_type}"),
            from_min=from_min,
            to_min=to_min,
        )

    def _format_budget(self, params: dict[str, str | int | bool | None]) -> str | None:
        cat_label = self._category_label(params.get("category"))
        if cat_label is None:
            return None
        from_min, to_min = params.get("from_min"), params.get("to_min")
        if _is_int(from_min) and _is_int(to_min):
            return self.tr.t("changes.action.budget_updated", category=cat_label, from_min=from_min, to_min=to_min)
        if from_min is None and _is_int(to_min):
            return self.tr.t("changes.action.budget_set", category=cat_label, to_min=to_min)
        if _is_int(from_min) and to_min is None:
            return self.tr.t("changes.action.budget_removed", category=cat_label)
        return None

    def _format_safesearch(self, params: dict[str, str | int | bool | None]) -> str | None:
        from_lvl, to_lvl = params.get("from_level"), params.get("to_level")
        if (
            not isinstance(from_lvl, str)
            or from_lvl not in _KNOWN_SAFESEARCH
            or not isinstance(to_lvl, str)
            or to_lvl not in _KNOWN_SAFESEARCH
        ):
            return None
        return self.tr.t(
            "changes.action.safesearch_updated",
            from_level=self.tr.t(f"changes.safesearch.{from_lvl}"),
            to_level=self.tr.t(f"changes.safesearch.{to_lvl}"),
        )

    def _format_summary(self, item: ipc.AuditItemView) -> str:
        code = item.action_code
        if code in _SIMPLE_ACTIONS:
            return self.tr.t(_SIMPLE_ACTIONS[code])
        if code in _TARGET_ACTIONS:
            if item.target:
                return self.tr.t(_TARGET_ACTIONS[code], target=item.target)
            count = item.params.get("count")
            if _is_int(count):
                return self.tr.t("changes.group.title", count=count)
            return self.tr.t("changes.action.unknown")
        if code in ("policy.category_blocked", "policy.category_unblocked"):
            cat_label = self._category_label(item.target)
            if cat_label:
                key = (
                    "changes.action.category_blocked"
                    if code == "policy.category_blocked"
                    else "changes.action.category_unblocked"
                )
                return self.tr.t(key, category=cat_label)
            count = item.params.get("count")
            if _is_int(count):
                return self.tr.t("changes.group.title", count=count)
            return self.tr.t("changes.action.unknown")
        if code == "policy.quota_updated":
            return self._format_quota(item.params) or self.tr.t("changes.action.unknown")
        if code == "policy.budget_updated":
            return self._format_budget(item.params) or self.tr.t("changes.action.unknown")
        if code == "policy.safesearch_updated":
            return self._format_safesearch(item.params) or self.tr.t("changes.action.unknown")
        minutes = item.params.get("minutes")
        if code == "command.add_minutes" and _is_int(minutes):
            return self.tr.t("changes.action.add_minutes", minutes=minutes)
        return self.tr.t("changes.action.unknown")

    def _item_details(self, item: ipc.AuditItemView) -> tuple[str, ...]:
        lines: list[str] = []
        if item.target:
            target_text = (
                self._category_label(item.target) or item.target
                if item.action_code in ("policy.category_blocked", "policy.category_unblocked")
                else item.target
            )
            lines.append(self.tr.t("changes.detail.target", target=target_text))
        if item.action_code == "policy.schedule_updated":
            opened, closed = item.params.get("slots_opened"), item.params.get("slots_closed")
            if _is_int(opened) and _is_int(closed):
                lines.append(self.tr.t("changes.detail.schedule_slots", opened=opened, closed=closed))
        return tuple(lines)

    def _build_groups(self, items_and_rows: list[tuple[ipc.AuditItemView, ChangeRow, str]]) -> tuple[ChangeGroup, ...]:
        buckets: dict[str, list[tuple[ChangeRow, str]]] = {}
        for item, row, detail_time in items_and_rows:
            key = f"{item.ts.isoformat()}|{item.actor_display}"
            buckets.setdefault(key, []).append((row, detail_time))
        groups: list[ChangeGroup] = []
        for key, entries in buckets.items():
            group_rows = [row for row, _ in entries]
            first, detail_time = entries[0]
            base_details = (
                self.tr.t("changes.detail.actor", actor=first.actor_text),
                self.tr.t("changes.detail.time", time=detail_time),
            )
            if len(group_rows) == 1:
                groups.append(
                    ChangeGroup(
                        group_key=key,
                        icon_glyph=first.icon_glyph,
                        title_text=first.summary_text,
                        actor_text=first.actor_text,
                        time_text=first.time_text,
                        items=(first,),
                        detail_lines=(*base_details, *first.detail_lines),
                    )
                )
            else:
                groups.append(
                    ChangeGroup(
                        group_key=key,
                        icon_glyph="📋",
                        title_text=self.tr.t("changes.group.title", count=len(group_rows)),
                        actor_text=first.actor_text,
                        time_text=first.time_text,
                        items=tuple(group_rows),
                        detail_lines=base_details,
                    )
                )
        return tuple(groups)

    def snapshot(self) -> ChangesSnapshot:
        """Build a freshly translated snapshot in the active locale."""
        paired: list[tuple[ipc.AuditItemView, ChangeRow, str]] = []
        for item in self.items:
            local_ts = item.ts.astimezone(self._display_tz)
            time_text = self.tr.dt(local_ts, fmt=_TIME_FORMAT)
            detail_time = f"{time_text} ({_format_tz_label(local_ts)})"
            row = ChangeRow(
                icon_glyph=_ACTION_ICONS.get(item.action_code, "🔔"),
                summary_text=self._format_summary(item),
                actor_text=item.actor_display or self.tr.t("changes.actor.system"),
                time_text=time_text,
                detail_lines=self._item_details(item),
            )
            paired.append((item, row, detail_time))
        rows = tuple(row for _, row, _ in paired)
        groups = self._build_groups(paired)
        return ChangesSnapshot(
            title=self.tr.t("tray.menu.changes"),
            back_label=self.tr.t("common.back"),
            empty_text=self.tr.t("changes.empty"),
            expand_label=self.tr.t("changes.detail.toggle_show"),
            collapse_label=self.tr.t("changes.detail.toggle_hide"),
            has_items=bool(groups),
            rows=rows,
            groups=groups,
        )
