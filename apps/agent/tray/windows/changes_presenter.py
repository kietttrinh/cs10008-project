"""ChangesPresenter: pure-Python NT5 rule-change log formatting and VI/EN translation.

Owner: SV-UI · Task: T-077
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, tzinfo
from typing import TypeGuard

from ogk_core.i18n.translator import Translator
from ogk_core.protocol import ipc

_TIME_FORMAT = "yyyy-MM-dd HH:mm"
_MAX_TARGET_DISPLAY = 60


def _is_int(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _elide(text: str, max_len: int = _MAX_TARGET_DISPLAY) -> str:
    return text if len(text) <= max_len else f"{text[: max_len - 1]}…"


_KNOWN_CATEGORIES = frozenset({"education", "entertainment", "social", "games", "adult", "uncategorized"})
_KNOWN_DAY_TYPES = frozenset({"weekday", "weekend"})
_KNOWN_SAFESEARCH = frozenset({"strict", "moderate", "off"})

_ACTION_ICONS: dict[str, str] = {
    "policy.first_applied": "sparkles",
    "policy.quota_updated": "timer",
    "policy.schedule_updated": "calendar",
    "policy.budget_updated": "target",
    "policy.domain_blocked": "globe",
    "policy.domain_unblocked": "circle-check",
    "policy.app_blocked": "puzzle",
    "policy.app_unblocked": "circle-check",
    "policy.category_blocked": "folder",
    "policy.category_unblocked": "circle-check",
    "policy.safesearch_updated": "search",
    "command.add_minutes": "clock",
    "command.lock": "lock",
    "command.unlock": "lock-open",
}

_SIMPLE_ACTIONS: dict[str, str] = {
    "policy.first_applied": "changes.action.first_applied",
    "command.lock": "changes.action.lock",
    "command.unlock": "changes.action.unlock",
}

_TARGET_ACTIONS: dict[str, tuple[str, str]] = {
    "policy.domain_blocked": ("changes.action.domain_blocked", "changes.action.domain_blocked_many"),
    "policy.domain_unblocked": ("changes.action.domain_unblocked", "changes.action.domain_unblocked_many"),
    "policy.app_blocked": ("changes.action.app_blocked", "changes.action.app_blocked_many"),
    "policy.app_unblocked": ("changes.action.app_unblocked", "changes.action.app_unblocked_many"),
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
    """Adjacent changes sharing the same (ts, actor_display) batch. Owner: SV-UI · Task: T-077"""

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
    local_note: str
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
        self.loaded: bool = False
        self.items: tuple[ipc.AuditItemView, ...] = ()

    def update(self, msg: ipc.PolicyChanges) -> ChangesSnapshot:
        """Store latest PolicyChanges list and return refreshed snapshot."""
        self.loaded = True
        self.items = tuple(msg.items)
        return self.snapshot()

    def _to_local(self, ts: datetime) -> datetime:
        try:
            return ts.astimezone(self._display_tz)
        except (OverflowError, OSError, ValueError):
            return ts

    def _category_label(self, raw: object) -> str | None:
        if not isinstance(raw, str) or not raw:
            return None
        return self.tr.t(f"category.{raw}") if raw in _KNOWN_CATEGORIES else _elide(raw)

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

    def _format_schedule(self, params: dict[str, str | int | bool | None]) -> str:
        day = params.get("day")
        if _is_int(day) and 0 <= day <= 6:
            return self.tr.t("changes.action.schedule_day", day=self.tr.t(f"changes.day.{day}"))
        return self.tr.t("changes.action.schedule_updated")

    def _format_budget(self, params: dict[str, str | int | bool | None]) -> str | None:
        count = params.get("count")
        if _is_int(count) and "category" not in params:
            return self.tr.t("changes.action.budget_updated_many", count=count)
        if "from_min" not in params or "to_min" not in params:
            return None
        cat_label = self._category_label(params.get("category"))
        if cat_label is None:
            return None
        from_min, to_min = params["from_min"], params["to_min"]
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
        if code == "policy.schedule_updated":
            return self._format_schedule(item.params)
        if code in _TARGET_ACTIONS:
            single_key, many_key = _TARGET_ACTIONS[code]
            if item.target:
                return self.tr.t(single_key, target=_elide(item.target))
            count = item.params.get("count")
            return self.tr.t(many_key, count=count) if _is_int(count) else self.tr.t("changes.action.unknown")
        if code in ("policy.category_blocked", "policy.category_unblocked"):
            blocked = code == "policy.category_blocked"
            cat_label = self._category_label(item.target)
            if cat_label:
                key = "changes.action.category_blocked" if blocked else "changes.action.category_unblocked"
                return self.tr.t(key, category=cat_label)
            count = item.params.get("count")
            many_key = "changes.action.category_blocked_many" if blocked else "changes.action.category_unblocked_many"
            return self.tr.t(many_key, count=count) if _is_int(count) else self.tr.t("changes.action.unknown")
        if code == "policy.quota_updated":
            return self._format_quota(item.params) or self.tr.t("changes.action.unknown")
        if code == "policy.budget_updated":
            return self._format_budget(item.params) or self.tr.t("changes.action.unknown")
        if code == "policy.safesearch_updated":
            return self._format_safesearch(item.params) or self.tr.t("changes.action.unknown")
        minutes = item.params.get("minutes")
        if code == "command.add_minutes" and _is_int(minutes):
            return self.tr.t("changes.action.add_minutes", count=minutes)
        return self.tr.t("changes.action.unknown")

    def _item_details(self, item: ipc.AuditItemView) -> tuple[str, ...]:
        lines: list[str] = []
        if item.action_code in _ACTION_ICONS and item.target:
            target_text = (
                self._category_label(item.target) or _elide(item.target)
                if item.action_code in ("policy.category_blocked", "policy.category_unblocked")
                else _elide(item.target)
            )
            lines.append(self.tr.t("changes.detail.target", target=target_text))
        if item.action_code == "policy.schedule_updated":
            opened, closed = item.params.get("slots_opened"), item.params.get("slots_closed")
            if _is_int(opened) and _is_int(closed):
                lines.append(self.tr.t("changes.detail.schedule_slots", opened=opened, closed=closed))
        if item.params.get("merged") is True:
            from_ver, to_ver = item.params.get("from_version"), item.params.get("to_version")
            if _is_int(from_ver) and _is_int(to_ver):
                lines.append(self.tr.t("changes.detail.merged", from_ver=from_ver, to_ver=to_ver))
            else:
                lines.append(self.tr.t("changes.detail.merged_generic"))
        if item.params.get("actor_assumed") is True:
            lines.append(self.tr.t("changes.detail.actor_assumed"))
        return tuple(lines)

    def _build_groups(self, items_and_rows: list[tuple[ipc.AuditItemView, ChangeRow]]) -> tuple[ChangeGroup, ...]:
        runs: list[tuple[str, str, list[ChangeRow]]] = []
        seen_counts: dict[str, int] = {}
        for item, row in items_and_rows:
            batch_id = f"{item.ts.isoformat()}|{item.actor_display}"
            if runs and runs[-1][0] == batch_id:
                runs[-1][2].append(row)
            else:
                occ = seen_counts.get(batch_id, 0)
                seen_counts[batch_id] = occ + 1
                runs.append((batch_id, f"{batch_id}#{occ}", [row]))

        groups: list[ChangeGroup] = []
        for _batch_id, key, group_rows in runs:
            first = group_rows[0]
            base_details = (
                self.tr.t("changes.detail.actor", actor=first.actor_text),
                self.tr.t("changes.detail.time", time=first.time_text),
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
                        icon_glyph="clipboard-list",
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
        paired: list[tuple[ipc.AuditItemView, ChangeRow]] = []
        for item in self.items:
            local_ts = self._to_local(item.ts)
            time_text = self.tr.dt(local_ts, fmt=_TIME_FORMAT)
            row = ChangeRow(
                icon_glyph=_ACTION_ICONS.get(item.action_code, "bell"),
                summary_text=self._format_summary(item),
                actor_text=item.actor_display or self.tr.t("changes.actor.system"),
                time_text=time_text,
                detail_lines=self._item_details(item),
            )
            paired.append((item, row))
        rows = tuple(row for _, row in paired)
        groups = self._build_groups(paired)
        empty_key = "changes.empty" if self.loaded else "common.loading"
        return ChangesSnapshot(
            title=self.tr.t("tray.menu.changes"),
            back_label=self.tr.t("common.back"),
            local_note=self.tr.t("changes.local_note"),
            empty_text=self.tr.t(empty_key),
            expand_label=self.tr.t("changes.detail.toggle_show"),
            collapse_label=self.tr.t("changes.detail.toggle_hide"),
            has_items=bool(groups),
            rows=rows,
            groups=groups,
        )
