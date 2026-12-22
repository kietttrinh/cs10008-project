"""Hourly usage buckets that become `app_stop` events (F3.1, NT2). Owner: SV-Client · Task: T-103.

How it works, for a beginner
----------------------------
The screen-time meter knows, tick by tick, how many seconds it just counted and which program was in the
foreground. The parent's report needs those seconds per program per day. Sending one event per tick would be
thousands of rows an hour, so this class keeps one stopwatch per (time window, program) and hands back one
closed row when the window ends.

What a "bucket" is: a window `[start, end)` of UTC time. It ends at the next full UTC hour OR at the next
local midnight of the child's policy time zone, whichever comes first. The midnight cut is the important
one: the server puts a whole event on the local day of its `ts`, so an event must never span two local days.
In a zone like Asia/Kathmandu (UTC+5:45) local midnight is not on a UTC hour, so a UTC hour is cut in two.

Why a delta is placed on the clock: a tick says "I counted `delta` seconds, ending now". If those seconds
straddle a bucket end (for example 5 s ending at 00:00:02), the part before the end goes to the old bucket
and the rest to the new one. If the clock jumped (the gap since the last tick is smaller than the delta), we
cannot know where the seconds fell, so they all go to the bucket of `now`; seconds are never invented. If the
clock went BACKWARDS (the first server sync can do that), the open buckets may carry a `ts` in the future,
which the server rejects, so they are thrown away.

Why a fractional remainder is carried: a closed row has whole seconds. Rounding each row would lose up to
one second per row; instead the leftover fraction is added to the next bucket of the same program.

Why the number of rows is capped: a fake tray could announce thousands of program names. The first
`MAX_SUBJECTS` names of a bucket keep their own row; every later NEW name is folded into one `other` row.

Data kept: program file name, a child and policy id, seconds. No path, no title, no URL (NT2).
This class has no I/O and no clock: the caller passes every instant in, which keeps it easy to test.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import UTC, datetime, time, timedelta, tzinfo
from zoneinfo import ZoneInfo

from ogk_core.domain.budgets import MAX_CHARGE_SEC

SUBJECT_OTHER = "other"  # row that holds every program after the first MAX_SUBJECTS of a bucket
MAX_SUBJECTS = 29  # own rows per bucket and context; with `other` at most 30 rows
MAX_CARRY = 256  # remainders kept; an evicted one loses less than a second
_EPSILON = 1e-9
_CLOCK_TOLERANCE_SEC = 0.05  # a tick gap this much shorter than its delta is a clock jump, not float noise
_HOUR = timedelta(hours=1)


@dataclass(frozen=True)
class BucketContext:
    """Who the seconds belong to, frozen when they are counted (a later policy change must not relabel them)."""

    child_id: str
    policy_id: str
    zone: str  # IANA name of the policy time zone, for example "Asia/Ho_Chi_Minh"


@dataclass(frozen=True)
class ClosedBucket:
    """One finished row: `seconds` whole seconds of `subject` in the bucket that starts at `start` (UTC)."""

    context: BucketContext
    subject: str
    start: datetime
    seconds: int


def bucket_bounds(moment: datetime, zone: tzinfo) -> tuple[datetime, datetime]:
    """Return the bucket `[start, end)` (UTC) that contains `moment` for a policy time zone."""
    moment = moment.astimezone(UTC)
    hour_start = moment.replace(minute=0, second=0, microsecond=0)
    local_date = moment.astimezone(zone).date()
    midnight = datetime.combine(local_date, time(), tzinfo=zone).astimezone(UTC)
    next_midnight = datetime.combine(local_date + timedelta(days=1), time(), tzinfo=zone).astimezone(UTC)
    start = midnight if hour_start < midnight <= moment else hour_start
    end = next_midnight if moment < next_midnight < hour_start + _HOUR else hour_start + _HOUR
    return start, end


@dataclass
class _Bucket:
    end: datetime
    seconds: dict[str, float] = field(default_factory=dict)
    named: int = 0  # distinct subjects that kept their own row (not counting `other`)


class UsageBuckets:
    """Collect counted seconds per (bucket, program) and return finished rows."""

    def __init__(self) -> None:
        self._open: dict[tuple[datetime, BucketContext], _Bucket] = {}
        self._carry: dict[tuple[BucketContext, str], float] = {}
        self._last: datetime | None = None  # trusted instant of the previous tick, even when it counted no usage

    def charge(self, context: BucketContext, subject: str, delta: float, now: datetime) -> list[ClosedBucket]:
        """Add `delta` counted seconds that ended at `now`; return the rows that closed because of it."""
        now = now.astimezone(UTC)
        previous = self._last
        if previous is not None and now < previous:
            self._open.clear()  # the clock went back: these buckets could carry a future `ts`
            self._carry.clear()
            previous = None
        self._last = now  # an idle tick still tells us where the next interval can begin
        if not math.isfinite(delta) or delta <= 0:
            return self.close_due(now)
        delta = min(delta, MAX_CHARGE_SEC)
        closed = self._flush_other_contexts(context)
        zone = ZoneInfo(context.zone)
        gap = None if previous is None else (now - previous).total_seconds()
        if gap is None or gap + _CLOCK_TOLERANCE_SEC < delta:
            self._add(context, zone, subject, now, delta)  # the whole delta goes to the bucket of `now`
        else:
            self._add_interval(context, zone, subject, now - timedelta(seconds=delta), now, delta)
        return closed + self.close_due(now)

    def close_due(self, now: datetime) -> list[ClosedBucket]:
        """Close every bucket whose end has passed."""
        now = now.astimezone(UTC)
        due = [key for key, bucket in self._open.items() if bucket.end <= now]
        return self._close(sorted(due, key=lambda key: key[0]))

    def flush_all(self) -> list[ClosedBucket]:
        """Close everything now (graceful stop, suspend)."""
        return self._close(sorted(self._open, key=lambda key: key[0]))

    def discard(self, child_id: str | None = None) -> None:
        """Forget open buckets without emitting them (purge, unbind); `None` forgets every child."""
        keep = {k: v for k, v in self._open.items() if child_id is not None and k[1].child_id != child_id}
        self._open = keep
        self._carry = {k: v for k, v in self._carry.items() if child_id is not None and k[0].child_id != child_id}

    def _flush_other_contexts(self, context: BucketContext) -> list[ClosedBucket]:
        stale = [key for key in self._open if key[1] != context]
        closed = self._close(sorted(stale, key=lambda key: key[0]))
        self._carry = {k: v for k, v in self._carry.items() if k[0] == context}
        return closed

    def _add_interval(
        self, context: BucketContext, zone: tzinfo, subject: str, begin: datetime, end: datetime, delta: float
    ) -> None:
        """Split the seconds of `[begin, end]` at every bucket end they cross."""
        cursor, remaining = begin, delta
        while remaining > _EPSILON:
            _, bucket_end = bucket_bounds(cursor, zone)
            take = min(remaining, (bucket_end - cursor).total_seconds())
            if take <= 0:
                take = remaining
            self._add(context, zone, subject, cursor, take)
            cursor += timedelta(seconds=take)
            remaining -= take

    def _add(self, context: BucketContext, zone: tzinfo, subject: str, moment: datetime, seconds: float) -> None:
        start, end = bucket_bounds(moment, zone)
        bucket = self._open.setdefault((start, context), _Bucket(end))
        name = subject.casefold()
        if name not in bucket.seconds and name != SUBJECT_OTHER:
            if bucket.named >= MAX_SUBJECTS:
                name = SUBJECT_OTHER
            else:
                bucket.named += 1
        bucket.seconds[name] = bucket.seconds.get(name, 0.0) + seconds

    def _close(self, keys: list[tuple[datetime, BucketContext]]) -> list[ClosedBucket]:
        rows: list[ClosedBucket] = []
        for key in keys:
            start, context = key
            bucket = self._open.pop(key)
            length = int((bucket.end - start).total_seconds())
            for subject in sorted(bucket.seconds):
                total = bucket.seconds[subject] + self._carry.pop((context, subject), 0.0)
                whole = max(0, math.floor(total + _EPSILON))
                rest = total - whole
                if rest > _EPSILON:
                    self._carry[(context, subject)] = rest
                if whole > 0:
                    rows.append(ClosedBucket(context, subject, start, min(whole, length)))
        while len(self._carry) > MAX_CARRY:
            del self._carry[next(iter(self._carry))]
        return rows
