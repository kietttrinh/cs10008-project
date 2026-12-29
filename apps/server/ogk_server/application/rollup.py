"""``RollUpUsage``: fold ``usage_event`` into ``daily_rollup``, one transaction per child (F3.2).

Each round *recomputes* the days of its window and replaces their rows, so a round that ran twice or
failed halfway cannot double-count. Days are local days of the child's policy time zone, computed
from the event's UTC ``ts`` (never the server's zone). The worker picks the window size (spec §3.3).

A round that read a child's events before "Delete all my child's data" committed must not write them
back (T-041 §8.3 item 1, T-046): inside the write transaction it looks for a ``child.history_deleted``
audit row since ``read started − DELETION_MARGIN`` and, if there is one, writes nothing for that child.
The margin covers a deletion whose audit ``ts`` is from before the read but whose commit came after it.

Owner: SV-Server · Task: T-041, T-046, T-124
"""

from __future__ import annotations

import asyncio
import uuid
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from zoneinfo import ZoneInfo

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import INT32_MAX

from ogk_server.application.history import HISTORY_DELETED
from ogk_server.application.policy_edit import DEFAULT_TZ
from ogk_server.application.ports import Actor, RollupEvent, UnitOfWork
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


PAUSE_SEC = 0.02  # between children: lets heartbeats and uploads take SQLite's write lock (spec T-041 §8.2)
DELETION_MARGIN = timedelta(minutes=5)  # a clear-history transaction longer than this is not expected (T-046)


def group_events(rows: Sequence[RollupEvent], tz: str) -> Totals:
    """Sum seconds and count events per ``(local day, type, subject)``; clamped to the 32-bit columns.

    Pure CPU work: the use case runs it in a thread so a big window never stalls the event loop.
    """
    totals: defaultdict[tuple[date, str, str], tuple[int, int]] = defaultdict(lambda: (0, 0))
    for row in rows:
        key = (local_day(row.ts, tz), row.type, row.subject)
        sec, count = totals[key]
        totals[key] = (min(sec + row.duration_sec, INT32_MAX), min(count + 1, INT32_MAX))
    return dict(totals)


class RollUpUsage:
    """``read_uow`` (optional, a read-only unit of work) serves the reads, so only the short
    DELETE + INSERT of a child holds the write lock; without it ``uow`` does both."""

    def __init__(self, uow: UnitOfWork, clock: Clock, read_uow: UnitOfWork | None = None) -> None:
        self._uow = uow
        self._read = read_uow if read_uow is not None else uow
        self._clock = clock

    async def __call__(self, days: int) -> RollupReport:
        """Recompute the last ``days`` local days of every child that has events in that time."""
        now = self._clock.wall()
        since = now - timedelta(days=days + 1)  # +1 day: covers any time zone offset
        async with self._read as u:
            children = await u.rollups.children_with_events(since, Actor.system())
        failed = 0
        for child_id in children:
            try:
                await self._one(child_id, now, days)
            except Exception as exc:  # not CancelledError; one family's problem must not stop the others
                log.error("rollup_child_failed", child_id=str(child_id), error_class=type(exc).__name__)
                failed += 1
            await asyncio.sleep(PAUSE_SEC)
        return RollupReport(children=len(children), failed=failed)

    async def _one(self, child_id: uuid.UUID, now: datetime, days: int) -> None:
        """Read and group outside the write lock; a late event only leaves the totals one round stale."""
        system = Actor.system()
        read_started = self._clock.wall()
        async with self._read as r:
            tz = await r.rollups.policy_tz(child_id, system) or DEFAULT_TZ
            last = local_day(now, tz)
            first = last - timedelta(days=days - 1)
            start = day_start(first, zone_of(tz))
            end = day_start(last + timedelta(days=1), zone_of(tz))
            rows = await r.rollups.events(child_id, start, end, system)
        totals = await asyncio.to_thread(group_events, rows, tz)
        async with self._uow as u:
            if not await u.children.lock(child_id, system):  # serialises with a clear (PostgreSQL)
                return  # the child was deleted meanwhile
            if await u.history.clearing_among({child_id}, system):
                return  # its events are still being deleted in batches (T-046 net review I1)
            if await u.audit.exists_since(HISTORY_DELETED, f"child:{child_id}", read_started - DELETION_MARGIN):
                return  # the history was deleted meanwhile: the next round recomputes from what is left
            await u.rollups.replace(child_id, first, last, totals, system)
            await u.commit()
