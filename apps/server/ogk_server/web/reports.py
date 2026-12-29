"""Report use cases for the parent dashboard: they return the view models of ``web/viewmodels.py`` (contract B).

They read only ``daily_rollup`` (plus requests, devices and the child's name), never the raw events,
so they stay fast with 90 days of history (F3.2). Live in ``web/`` like ``schedule_settings.py``:
``application`` may not import the view models (import-linter, 02 §3).

Owner: SV-Server · Task: T-041, T-095, T-104
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import date, datetime, timedelta
from typing import Any

from ogk_core.domain.clock import Clock

from ogk_server.application.policy_edit import DEFAULT_TZ
from ogk_server.application.ports import (
    Actor,
    DeviceRow,
    EncryptedColumn,
    FieldCipher,
    RequestRecord,
    UnitOfWork,
)
from ogk_server.application.reports import CATEGORIES, UNCATEGORIZED, CategoryIndex, local_day, top_n
from ogk_server.application.requests import MAX_PENDING_REPORTS
from ogk_server.web.report_presenter import resolve_report_date, week_bounds_sun_sat
from ogk_server.web.viewmodels import ChildTodayVM, DeviceVM, RequestVM, UsageItem, WeekVM

# Every request that can be pending at once: the report cap plus the one `more_time` (spec T-048 D4).
MAX_PENDING = MAX_PENDING_REPORTS + 1
WEEK_DAYS = 7
ONLINE_WINDOW = timedelta(minutes=3)  # three missed heartbeats at 60 s (spec T-041 D5); T-044 may replace it
APP, WEB = "app_stop", "domain_query"
BLOCKS = ("blocked_app", "blocked_domain")


def _iso(at: datetime) -> str:
    return at.isoformat(timespec="seconds")


def _quota_sec(body: Mapping[str, Any] | None, day: date) -> int | None:
    """Today's quota in seconds from the policy body: the weekend value on Saturday/Sunday; None without a policy."""
    quota = (body or {}).get("quota_min")
    minutes = quota.get("weekend" if day.weekday() >= 5 else "weekday") if isinstance(quota, Mapping) else None
    return minutes * 60 if isinstance(minutes, int) else None


def _request_vm(r: RequestRecord) -> RequestVM:
    return RequestVM(
        id=str(r.id),
        kind=r.kind,  # type: ignore[arg-type]  # the table's CHECK limits it to the two literals
        subject=r.subject,
        minutes=r.minutes,
        reason=r.reason,  # type: ignore[arg-type]
        created_at=_iso(r.created_at),
        status=r.status,  # type: ignore[arg-type]
    )


def is_online(last_seen: datetime | None, now: datetime) -> bool:
    return last_seen is not None and now - last_seen <= ONLINE_WINDOW


def _device_vm(d: DeviceRow, cipher: FieldCipher, now: datetime) -> DeviceVM:
    seen = d.last_seen
    return DeviceVM(
        id=str(d.id),
        hostname=""
        if d.hostname_enc is None
        else cipher.decrypt(EncryptedColumn.DEVICE_HOSTNAME, d.id, d.hostname_enc),
        online=is_online(seen, now),
        last_seen="" if seen is None else _iso(seen),
        policy_version=d.policy_version,
        flags=list(d.flags),
        number=d.pc_number,
    )


def _zone_name(body: Mapping[str, Any] | None) -> str:
    """The policy's time zone name; the default without a policy or with something that is not text."""
    zone = body.get("tz") if body else None
    return zone if isinstance(zone, str) else DEFAULT_TZ


class GetChildToday:
    """The parent's "today" page of one child, from ``daily_rollup`` only (never the raw events)."""

    def __init__(self, uow: UnitOfWork, cipher: FieldCipher, clock: Clock) -> None:
        self._uow = uow
        self._cipher = cipher
        self._clock = clock

    async def __call__(self, actor: Actor, child_id: uuid.UUID, day: str | None = None) -> ChildTodayVM:
        """``NotFound`` when ``actor`` does not own ``child_id`` (or there is no such child).

        ``day`` (``YYYY-MM-DD``) shows another local day, clamped to the 90 days kept; absent or not a
        date: today. Requests and devices are always the current ones.
        """
        now = self._clock.wall()
        async with self._uow as u:
            await u.children.get_owned(child_id, actor)
            policy = await u.policies.latest(child_id, actor)
            body = policy.body if policy else None
            tz = _zone_name(body)
            shown, _, today = resolve_report_date(day, local_day(now, tz))
            totals = await u.reports.totals(child_id, shown, shown, frozenset({APP, WEB, *BLOCKS}), actor)
            requests = await u.reports.pending_requests(child_id, MAX_PENDING, actor)
            devices = await u.reports.devices(child_id, actor)
            profile = await u.reports.profile(child_id, actor)
        index = CategoryIndex.from_body(body)
        apps = {t.subject: t.total_sec for t in totals if t.type == APP}
        webs = {t.subject: t.total_sec for t in totals if t.type == WEB}
        return ChildTodayVM(
            child_id=str(child_id),
            name=self._cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, child_id, profile.display_name_enc),
            used_sec=sum(apps.values()),
            quota_sec=_quota_sec(body, shown),
            top_apps=[UsageItem(s, index.app(s), sec) for s, sec in top_n(apps)],
            top_domains=[UsageItem(s, index.domain(s), sec) for s, sec in top_n(webs)],
            blocked_count=sum(t.count for t in totals if t.type in BLOCKS),
            pending_requests=[_request_vm(r) for r in requests],
            devices=[_device_vm(d, self._cipher, now) for d in devices],
            has_app_data=bool(apps),
            has_web_data=bool(webs),
            day=shown.isoformat(),
            max_day=today.isoformat(),
            is_today=shown == today,
        )


class ListPendingRequests:
    """The pending child requests of one child, oldest first, at most 20 (NT3, spec T-048 §2.2).

    The dashboard asks for it every few seconds (D7), so it reads one indexed query and nothing else.
    """

    def __init__(self, uow: UnitOfWork) -> None:
        self._uow = uow

    async def __call__(self, actor: Actor, child_id: uuid.UUID) -> list[RequestVM]:
        """``NotFound`` when ``actor`` does not own ``child_id`` (or there is no such child)."""
        async with self._uow as u:
            requests = await u.reports.pending_requests(child_id, MAX_PENDING, actor)
        return [_request_vm(r) for r in requests]


class GetWeekReport:
    """The 7-day chart of one child: time per local day and per category (``app_stop`` time only, D1)."""

    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(self, actor: Actor, child_id: uuid.UUID, week_of: str | None = None) -> WeekVM:
        """``NotFound`` when ``actor`` does not own ``child_id`` (or there is no such child).

        Without ``week_of``: the 7 local days ending today. With it: the Sunday-Saturday week holding
        that date, clamped to the 90 days kept (text that is not a date means the current week).
        """
        now = self._clock.wall()
        async with self._uow as u:
            await u.children.get_owned(child_id, actor)
            policy = await u.policies.latest(child_id, actor)
            body = policy.body if policy else None
            tz = _zone_name(body)
            today = local_day(now, tz)
            last = today if week_of is None else week_bounds_sun_sat(resolve_report_date(week_of, today)[0])[1]
            days = [last - timedelta(days=n) for n in range(WEEK_DAYS - 1, -1, -1)]
            totals = await u.reports.totals(child_id, days[0], last, frozenset({APP}), actor)
        index = CategoryIndex.from_body(body)
        per_day: dict[date, int] = dict.fromkeys(days, 0)
        per_category = dict.fromkeys(CATEGORIES, 0)
        for t in totals:
            per_day[t.day] += t.total_sec
            category = index.app(t.subject)
            per_category[category if category in per_category else UNCATEGORIZED] += t.total_sec
        return WeekVM(
            child_id=str(child_id),
            days=[d.isoformat() for d in days],
            seconds_per_day=[per_day[d] for d in days],
            seconds_per_category=per_category,
            has_app_data=bool(totals),
            max_day=today.isoformat(),
        )
