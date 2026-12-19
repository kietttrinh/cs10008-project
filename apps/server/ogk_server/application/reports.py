"""Daily/weekly report use cases, top 10 — return the view models in web/viewmodels.py.

This module holds the pure helpers first (T-041 step 1): the local day of an event, the category of
a subject at read time (spec §3.4) and the top-N order. The use cases come on top of them.

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ogk_core.domain.clock import Clock

from ogk_server.application.policy_edit import DEFAULT_TZ
from ogk_server.application.ports import Actor, DeviceRow, FieldCipher, RequestRecord, UnitOfWork
from ogk_server.web.viewmodels import ChildTodayVM, DeviceVM, RequestVM, UsageItem

UNCATEGORIZED = "uncategorized"
CATEGORIES = ("education", "entertainment", "social", "games", "adult", UNCATEGORIZED)  # F2.4, as week.json
TOP_N = 10
MAX_PENDING = 20
ONLINE_WINDOW = timedelta(minutes=3)  # three missed heartbeats at 60 s (spec T-041 D5); T-044 may replace it
APP, WEB = "app_stop", "domain_query"
BLOCKS = ("blocked_app", "blocked_domain")


def zone_of(tz: str) -> ZoneInfo:
    try:
        return ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return ZoneInfo(DEFAULT_TZ)  # a name this server cannot resolve must not stop the report


def local_day(at: datetime, tz: str) -> date:
    """The calendar day of the aware instant ``at`` in the time zone ``tz`` (never the server's own zone)."""
    return at.astimezone(zone_of(tz)).date()


@dataclass(frozen=True)
class CategoryIndex:
    """Category of an app or a domain, read from the child's *latest* policy body (spec §3.4)."""

    _apps: Mapping[str, str]
    _domains: Mapping[str, str]

    @classmethod
    def from_body(cls, body: Mapping[str, Any] | None) -> CategoryIndex:
        """Build from ``body["apps"]`` / ``body["domains"]``; a malformed row is skipped, not raised."""
        apps: dict[str, str] = {}
        domains: dict[str, str] = {}
        for row in (body or {}).get("apps", []):
            if isinstance(row, Mapping) and isinstance(row.get("name"), str) and isinstance(row.get("category"), str):
                apps[row["name"].casefold()] = row["category"]
        for row in (body or {}).get("domains", []):
            suffix, category = (row.get("suffix"), row.get("category")) if isinstance(row, Mapping) else (None, None)
            if isinstance(suffix, str) and isinstance(category, str):
                domains[suffix.casefold()] = category
        return cls(apps, domains)

    def app(self, name: str) -> str:
        return self._apps.get(name.casefold(), UNCATEGORIZED)

    def domain(self, subject: str) -> str:
        """Walk the labels from the full name towards the TLD: the first rule hit is the longest suffix."""
        labels = subject.casefold().split(".")
        for i in range(len(labels)):
            category = self._domains.get(".".join(labels[i:]))
            if category is not None:
                return category
        return UNCATEGORIZED


def top_n(totals: Mapping[str, int], n: int = TOP_N) -> list[tuple[str, int]]:
    """The ``n`` subjects with the most seconds; ties by subject, so the order is stable."""
    return sorted(totals.items(), key=lambda item: (-item[1], item[0]))[:n]


def _iso(at: datetime) -> str:
    return at.isoformat(timespec="seconds")


def _quota_sec(body: Mapping[str, Any] | None, day: date) -> int:
    """Today's quota in seconds from the policy body: the weekend value on Saturday/Sunday; 0 without a policy."""
    quota = (body or {}).get("quota_min")
    minutes = quota.get("weekend" if day.weekday() >= 5 else "weekday") if isinstance(quota, Mapping) else None
    return minutes * 60 if isinstance(minutes, int) else 0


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


def _device_vm(d: DeviceRow, cipher: FieldCipher, now: datetime) -> DeviceVM:
    seen = d.last_seen
    return DeviceVM(
        id=str(d.id),
        hostname="" if d.hostname_enc is None else cipher.decrypt(d.hostname_enc),
        online=seen is not None and now - seen <= ONLINE_WINDOW,
        last_seen="" if seen is None else _iso(seen),
        policy_version=d.policy_version,
        flags=list(d.flags),
    )


class GetChildToday:
    """The parent's "today" page of one child, from ``daily_rollup`` only (never the raw events)."""

    def __init__(self, uow: UnitOfWork, cipher: FieldCipher, clock: Clock) -> None:
        self._uow = uow
        self._cipher = cipher
        self._clock = clock

    async def __call__(self, actor: Actor, child_id: uuid.UUID) -> ChildTodayVM:
        """``NotFound`` when ``actor`` does not own ``child_id`` (or there is no such child)."""
        now = self._clock.wall()
        async with self._uow as u:
            await u.children.get_owned(child_id, actor)
            policy = await u.policies.latest(child_id, actor)
            body = policy.body if policy else None
            tz = body.get("tz") if body and isinstance(body.get("tz"), str) else DEFAULT_TZ
            day = local_day(now, tz)
            totals = await u.reports.totals(child_id, day, day, frozenset({APP, WEB, *BLOCKS}), actor)
            requests = await u.reports.pending_requests(child_id, MAX_PENDING, actor)
            devices = await u.reports.devices(child_id, actor)
            profile = await u.reports.profile(child_id, actor)
        index = CategoryIndex.from_body(body)
        apps = {t.subject: t.total_sec for t in totals if t.type == APP}
        webs = {t.subject: t.total_sec for t in totals if t.type == WEB}
        return ChildTodayVM(
            child_id=str(child_id),
            name=self._cipher.decrypt(profile.display_name_enc),
            used_sec=sum(apps.values()),
            quota_sec=_quota_sec(body, day),
            top_apps=[UsageItem(s, index.app(s), sec) for s, sec in top_n(apps)],
            top_domains=[UsageItem(s, index.domain(s), sec) for s, sec in top_n(webs)],
            blocked_count=sum(t.count for t in totals if t.type in BLOCKS),
            pending_requests=[_request_vm(r) for r in requests],
            devices=[_device_vm(d, self._cipher, now) for d in devices],
            has_app_data=bool(apps),
            has_web_data=bool(webs),
        )
