"""``RollUpUsage``: fold ``usage_event`` into ``daily_rollup``, one transaction per child (F3.2).

Each round *recomputes* the days of its window and replaces their rows, so a round that ran twice or
failed halfway cannot double-count. Days are local days of the child's policy time zone, computed
from the event's UTC ``ts`` (never the server's zone). The worker picks the window size (spec §3.3).

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from zoneinfo import ZoneInfo

import structlog
from ogk_core.domain.clock import Clock

from ogk_server.application.policy_edit import DEFAULT_TZ
from ogk_server.application.ports import Actor, UnitOfWork
from ogk_server.application.reports import local_day, zone_of

log = structlog.get_logger(__name__)

Totals = dict[tuple[date, str, str], tuple[int, int]]


@dataclass(frozen=True)
class RollupReport:
    children: int  # children with events in the window
    failed: int  # of those, how many raised (logged, the rest went on)


def day_start(day: date, zone: ZoneInfo) -> datetime:
    """Midnight at the start of local ``day``, as an aware instant."""
    return datetime.combine(day, time(), tzinfo=zone)


class RollUpUsage:
    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(self, days: int) -> RollupReport:
        """Recompute the last ``days`` local days of every child that has events in that time."""
        now = self._clock.wall()
        since = now - timedelta(days=days + 1)  # +1 day: covers any time zone offset
        async with self._uow as u:
            children = await u.rollups.children_with_events(since, Actor.system())
        failed = 0
        for child_id in children:
            try:
                await self._one(child_id, now, days)
            except Exception:  # not CancelledError; one family's problem must not stop the others
                log.error("rollup_child_failed", child_id=str(child_id))
                failed += 1
        return RollupReport(children=len(children), failed=failed)

    async def _one(self, child_id: uuid.UUID, now: datetime, days: int) -> None:
        system = Actor.system()
        async with self._uow as u:
            tz = await u.rollups.policy_tz(child_id, system) or DEFAULT_TZ
            zone = zone_of(tz)
            last = local_day(now, tz)
            first = last - timedelta(days=days - 1)
            start, end = day_start(first, zone), day_start(last + timedelta(days=1), zone)
            rows = await u.rollups.events(child_id, start, end, system)
            totals: defaultdict[tuple[date, str, str], tuple[int, int]] = defaultdict(lambda: (0, 0))
            for row in rows:
                key = (local_day(row.ts, tz), row.type, row.subject)
                sec, count = totals[key]
                totals[key] = (sec + row.duration_sec, count + 1)
            await u.rollups.replace(child_id, first, last, totals, system)
            await u.commit()
