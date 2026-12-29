"""Pure presentation helpers for parent dashboard today & weekly reports (F3.2, F6.5).

Formats ``ChildTodayVM`` and ``WeekVM`` into template-ready display values and JSON chart payloads
so Jinja templates remain logic-light and safe against zero quotas or malformed timestamps.

Owner: SV-UI · Task: T-043, T-104
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime, timedelta, tzinfo
from typing import Any

from ogk_core.i18n.translator import Translator

from ogk_server.web.viewmodels import (
    AuditEntryVM,
    AuditPageVM,
    ChildTodayVM,
    DeviceVM,
    RequestVM,
    UsageItem,
    WeekVM,
)

RETENTION_DAYS = 90


@dataclass(frozen=True)
class UsageRowView:
    subject: str
    category: str
    category_label: str
    minutes: int
    duration_text: str
    percent: int


_KNOWN_DEVICE_FLAGS = ("clock_tamper", "tray_unavailable")


@dataclass(frozen=True)
class DeviceRowView:
    id: str
    hostname: str
    online: bool
    last_seen_text: str
    policy_version: int | None
    flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class RequestRowView:
    id: str
    kind: str
    summary_text: str
    reason_text: str
    created_text: str
    status: str


@dataclass(frozen=True)
class TodayDisplay:
    title: str
    used_label: str
    blocked_label: str
    apps_label: str
    domains_label: str
    is_today: bool
    used_min: int
    quota_min: int | None  # None: no policy yet
    quota_pct: int
    used_text: str
    quota_text: str
    blocked_text: str
    top_apps: list[UsageRowView]
    top_domains: list[UsageRowView]
    devices: list[DeviceRowView]
    requests: list[RequestRowView]


@dataclass(frozen=True)
class WeekDisplay:
    total_text: str
    avg_text: str
    days_chart_json: str
    categories_chart_json: str
    day_rows: list[tuple[str, str]]
    category_rows: list[tuple[str, str]]


@dataclass(frozen=True)
class DateStripItem:
    value: str
    top_label: str
    sub_label: str
    selected: bool
    url: str


def _sec_to_min(seconds: int) -> int:
    return max(0, round(seconds / 60))


def _format_iso_dt(raw: str, tr: Translator, zone: tzinfo | None = None) -> str:
    """``raw`` in ``zone`` (the child's local time); without a zone, as written."""
    if not raw:
        return "—"
    try:
        at = datetime.fromisoformat(raw)
        return tr.dt(at.astimezone(zone) if zone is not None and at.tzinfo is not None else at)
    except (ValueError, OverflowError, OSError):
        return raw


@dataclass(frozen=True)
class AuditRowView:
    time_text: str
    entry: AuditEntryVM


def present_audit(vm: AuditPageVM, tr: Translator) -> list[AuditRowView]:
    """Rows of ``audit.html`` (F6.5); ``entry.ts`` already carries the child's local offset."""
    return [AuditRowView(_format_iso_dt(entry.ts, tr), entry) for entry in vm.entries]


def _format_day_label(raw_iso: str, tr: Translator) -> str:
    try:
        d = date.fromisoformat(raw_iso)
    except ValueError:
        return raw_iso
    day_name = tr.t(f"dash.day.{d.weekday()}")
    return f"{day_name} {d.day:02d}/{d.month:02d}"


def _usage_rows(items: list[UsageItem], tr: Translator) -> list[UsageRowView]:
    top = items[:10]
    peak = max((item.seconds for item in top), default=0)
    rows: list[UsageRowView] = []
    for item in top:
        mins = _sec_to_min(item.seconds)
        pct = min(100, round(item.seconds * 100 / peak)) if peak > 0 else 0
        rows.append(
            UsageRowView(
                subject=item.subject,
                category=item.category,
                category_label=tr.t(f"category.{item.category}"),
                minutes=mins,
                duration_text=tr.t("dash.reports.minutes_short", value=tr.number(mins)),
                percent=pct,
            )
        )
    return rows


def _device_rows(
    devices: list[DeviceVM], tr: Translator, zone: tzinfo | None = None, *, child_name: str = ""
) -> list[DeviceRowView]:
    return [
        DeviceRowView(
            id=d.id,
            hostname=(
                tr.t("dash.profiles.pc_name", number=d.number, name=child_name)
                if d.number > 0 and child_name
                else (d.hostname or d.id)
            ),
            online=d.online,
            last_seen_text=_format_iso_dt(d.last_seen, tr, zone),
            policy_version=d.policy_version,
            flags=tuple(flag for flag in _KNOWN_DEVICE_FLAGS if flag in d.flags),
        )
        for d in devices
    ]


def request_rows(requests: list[RequestVM], tr: Translator, zone: tzinfo | None = None) -> list[RequestRowView]:
    rows: list[RequestRowView] = []
    for req in requests:
        if req.kind == "more_time":
            mins = req.minutes or 0
            summary = tr.t("dash.reports.req_more_time", minutes=tr.number(mins))
            reason = tr.t(f"dash.reports.reason.{req.reason}") if req.reason else ""
        else:
            summary = tr.t("dash.reports.req_wrong_block", subject=req.subject or "—")
            reason = ""
        rows.append(
            RequestRowView(
                id=req.id,
                kind=req.kind,
                summary_text=summary,
                reason_text=reason,
                created_text=_format_iso_dt(req.created_at, tr, zone),
                status=req.status,
            )
        )
    return rows


def resolve_report_date(raw: str | None, max_day: date) -> tuple[date, date, date]:
    """Clamp ``raw`` (YYYY-MM-DD) into the rolling 90-day window ``[max_day - 89, max_day]``."""
    min_day = max_day - timedelta(days=RETENTION_DAYS - 1)
    if not raw:
        return max_day, min_day, max_day
    try:
        chosen = date.fromisoformat(raw.strip())
    except ValueError:
        return max_day, min_day, max_day
    clamped = min(max(chosen, min_day), max_day)
    return clamped, min_day, max_day


def week_bounds_sun_sat(d: date) -> tuple[date, date]:
    """Return the Sunday–Saturday week containing ``d``."""
    days_since_sun = (d.weekday() + 1) % 7
    start_sun = d - timedelta(days=days_since_sun)
    return start_sun, start_sun + timedelta(days=6)


def resolve_week_start(raw: str | None, max_day: date) -> tuple[date, date]:
    """Resolve a Sunday–Saturday week within the 90-day retention window."""
    chosen, _, _ = resolve_report_date(raw, max_day)
    return week_bounds_sun_sat(chosen)


def shift_week_to_start(vm: WeekVM, start_sun: date) -> WeekVM:
    """Return a copy of ``vm`` whose 7 ISO days span Sunday..Saturday starting at ``start_sun``."""
    shifted_days = [(start_sun + timedelta(days=offset)).isoformat() for offset in range(7)]
    return WeekVM(
        child_id=vm.child_id,
        days=shifted_days,
        seconds_per_day=list(vm.seconds_per_day),
        seconds_per_category=dict(vm.seconds_per_category),
    )


def build_day_strip(
    selected: date,
    max_day: date,
    tr: Translator,
    *,
    query_lang: str | None = None,
    base_url: str = "/web/demo/today",
) -> list[DateStripItem]:
    """Build 90 scrollable daily items in chronological order (oldest left → newest right)."""
    suffix = f"&lang={query_lang}" if query_lang else ""
    items: list[DateStripItem] = []
    for offset in range(RETENTION_DAYS - 1, -1, -1):
        d = max_day - timedelta(days=offset)
        iso = d.isoformat()
        items.append(
            DateStripItem(
                value=iso,
                top_label=tr.t(f"dash.day.{d.weekday()}"),
                sub_label=f"{d.day:02d}/{d.month:02d}",
                selected=(d == selected),
                url=f"{base_url}?day={iso}{suffix}",
            )
        )
    return items


def build_week_strip(
    selected_start: date,
    max_day: date,
    tr: Translator,
    *,
    query_lang: str | None = None,
    base_url: str = "/web/demo/report-week",
) -> list[DateStripItem]:
    """Build scrollable Sunday–Saturday week items in chronological order (oldest left → newest right)."""
    min_day = max_day - timedelta(days=RETENTION_DAYS - 1)
    cur_sun, cur_sat = week_bounds_sun_sat(max_day)
    sun_lbl, sat_lbl = tr.t("dash.day.6"), tr.t("dash.day.5")
    suffix = f"&lang={query_lang}" if query_lang else ""
    items: list[DateStripItem] = []
    while cur_sat >= min_day:
        iso = cur_sun.isoformat()
        items.append(
            DateStripItem(
                value=iso,
                top_label=f"{sun_lbl} {cur_sun.day:02d}/{cur_sun.month:02d}",
                sub_label=f"{sat_lbl} {cur_sat.day:02d}/{cur_sat.month:02d}",
                selected=(cur_sun == selected_start),
                url=f"{base_url}?week={iso}{suffix}",
            )
        )
        cur_sun -= timedelta(days=7)
        cur_sat -= timedelta(days=7)
    items.reverse()
    return items


def _day_labels(vm: ChildTodayVM, tr: Translator) -> dict[str, str]:
    """Title and headings: "today" wording for today, the date and neutral headings for a past day (T-104)."""
    if vm.is_today:
        return {
            "title": tr.t("dash.reports.today_title", name=vm.name),
            "used_label": tr.t("dash.reports.used_today"),
            "blocked_label": tr.t("dash.reports.blocked_today"),
            "apps_label": tr.t("dash.reports.top_apps"),
            "domains_label": tr.t("dash.reports.top_domains"),
        }
    return {
        "title": tr.t("dash.reports.day_title", date=_format_day_label(vm.day, tr), name=vm.name),
        "used_label": tr.t("dash.reports.used_day"),
        "blocked_label": tr.t("dash.reports.blocked_day"),
        "apps_label": tr.t("dash.reports.top_apps_day"),
        "domains_label": tr.t("dash.reports.top_domains_day"),
    }


def _quota_bar(used_sec: int, quota_sec: int | None, tr: Translator) -> tuple[int, str]:
    """Bar percentage and text. ``None`` is "no limit"; with a quota of 0 any use fills the bar (T-112)."""
    if quota_sec is None:
        return 0, tr.t("dash.reports.no_quota")
    pct = min(100, round(used_sec * 100 / quota_sec)) if quota_sec > 0 else 100 * (used_sec > 0)
    used, quota = tr.number(_sec_to_min(used_sec)), tr.number(_sec_to_min(quota_sec))
    return pct, tr.t("dash.reports.quota_of", used=used, quota=quota)


def present_today(vm: ChildTodayVM, tr: Translator, zone: tzinfo | None = None) -> TodayDisplay:
    """Build translated display fields for ``child.html`` / ``_today.html`` / ``_requests.html``."""
    used_min = _sec_to_min(vm.used_sec)
    pct, quota_text = _quota_bar(vm.used_sec, vm.quota_sec, tr)
    minutes_text = tr.t("dash.reports.minutes_short", value=tr.number(used_min))
    return TodayDisplay(
        **_day_labels(vm, tr),
        is_today=vm.is_today,
        used_min=used_min,
        quota_min=None if vm.quota_sec is None else _sec_to_min(vm.quota_sec),
        quota_pct=pct,
        used_text=minutes_text if vm.has_app_data else tr.t("dash.reports.no_data"),
        quota_text=quota_text,
        blocked_text=tr.number(vm.blocked_count),
        top_apps=_usage_rows(vm.top_apps, tr),
        top_domains=_usage_rows(vm.top_domains, tr),
        devices=_device_rows(vm.devices, tr, zone, child_name=vm.name),
        requests=request_rows(vm.pending_requests, tr, zone),
    )


def present_week(vm: WeekVM, tr: Translator) -> WeekDisplay:
    """Build translated KPIs, accessible rows, and JSON chart payloads for ``report_week.html``."""
    day_labels = [_format_day_label(day, tr) for day in vm.days]
    day_mins = [_sec_to_min(sec) for sec in vm.seconds_per_day]
    total_min = sum(day_mins)
    begun = sum(1 for day in vm.days if not vm.max_day or day <= vm.max_day)  # ISO dates sort as text
    avg_min = round(total_min / begun) if begun else 0
    no_data = None if vm.has_app_data else tr.t("dash.reports.no_data")

    cat_labels: list[str] = []
    cat_mins: list[int] = []
    cat_rows: list[tuple[str, str]] = []
    for cat, sec in vm.seconds_per_category.items():
        label = tr.t(f"category.{cat}")
        mins = _sec_to_min(sec)
        cat_labels.append(label)
        cat_mins.append(mins)
        cat_rows.append((label, no_data or tr.t("dash.reports.minutes_short", value=tr.number(mins))))

    day_rows = []
    for day, lbl, mins in zip(vm.days, day_labels, day_mins, strict=True):
        text = no_data or tr.t("dash.reports.minutes_short", value=tr.number(mins))
        if vm.max_day and day > vm.max_day:  # not begun: "0 min" would be a claim about a day to come
            text = tr.t("dash.reports.no_data")
        day_rows.append((lbl, text))
    days_payload: dict[str, Any] = {
        "kind": "bar",
        "labels": day_labels,
        "values": day_mins,
        "unit": tr.t("dash.reports.minutes_short", value="{v}"),
    }
    cats_payload: dict[str, Any] = {
        "kind": "hbar",
        "labels": cat_labels,
        "values": cat_mins,
        "unit": tr.t("dash.reports.minutes_short", value="{v}"),
    }
    return WeekDisplay(
        total_text=no_data or tr.t("dash.reports.minutes_short", value=tr.number(total_min)),
        avg_text=no_data or tr.t("dash.reports.minutes_short", value=tr.number(avg_min)),
        days_chart_json=json.dumps(days_payload, ensure_ascii=False),
        categories_chart_json=json.dumps(cats_payload, ensure_ascii=False),
        day_rows=day_rows,
        category_rows=cat_rows,
    )
