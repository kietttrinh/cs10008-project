"""Count query-active minutes in hourly buckets. Owner: SV-Client · Task: T-103."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from ogk_core.domain.usage_buckets import BucketContext, ClosedBucket, bucket_bounds

_MAX_SITES = 200
_MINUTE = timedelta(minutes=1)


@dataclass
class _QueryBucket:
    end: datetime
    sites: dict[str, set[datetime]] = field(default_factory=dict)


class QueryTally:
    """Keep distinct minutes per site without retaining individual queries."""

    def __init__(self) -> None:
        self._open: dict[tuple[datetime, BucketContext], _QueryBucket] = {}
        self._last: datetime | None = None
        self.dropped_sites = 0

    def observe(self, context: BucketContext, site: str, now: datetime) -> list[ClosedBucket]:
        """Close elapsed buckets and those from other contexts before counting a query."""
        now = now.astimezone(UTC)
        closed = self.close_due(now)
        # Drop unfinished minutes from the old context so both contexts cannot count the same minute.
        closed.extend(self._close([key for key in self._open if key[1] != context], now))
        start, end = bucket_bounds(now, ZoneInfo(context.zone))
        bucket = self._open.setdefault((start, context), _QueryBucket(end))
        if site not in bucket.sites and len(bucket.sites) >= _MAX_SITES:
            # Forget overflow names immediately, even if the same one queries again.
            self.dropped_sites += 1
        else:
            bucket.sites.setdefault(site, set()).add(now.replace(second=0, microsecond=0))
        return closed

    def close_due(self, now: datetime) -> list[ClosedBucket]:
        """Advance trusted time even when there are no new queries."""
        now = now.astimezone(UTC)
        self._advance(now)
        due = [key for key, bucket in self._open.items() if bucket.end <= now]
        return self._close(due, now)

    def flush_all(self, now: datetime | None = None) -> list[ClosedBucket]:
        """Flush completed minutes, using the last observed time if no time is supplied."""
        instant = self._last if now is None else now.astimezone(UTC)
        if instant is None:
            return []
        self._advance(instant)
        return self._close(list(self._open), instant)

    def discard(self, child_id: str | None = None) -> None:
        """Forget pending activity when its owner deletes their data."""
        self._open = {
            key: bucket for key, bucket in self._open.items() if child_id is not None and key[1].child_id != child_id
        }

    def _advance(self, now: datetime) -> None:
        if self._last is not None and now < self._last:
            self._open.clear()  # A clock correction can leave pending buckets in the future.
        self._last = now

    def _close(self, keys: list[tuple[datetime, BucketContext]], now: datetime) -> list[ClosedBucket]:
        rows: list[ClosedBucket] = []
        for key in sorted(keys, key=lambda key: key[0]):
            start, context = key
            bucket = self._open.pop(key)
            length = int((bucket.end - start).total_seconds())
            for site, minutes in sorted(bucket.sites.items()):
                # An early flush drops the current minute so a restart can count it at most once.
                count = sum(min(minute + _MINUTE, bucket.end) <= now for minute in minutes)
                if count:
                    rows.append(ClosedBucket(context, site, start, min(60 * count, length)))
        return rows
