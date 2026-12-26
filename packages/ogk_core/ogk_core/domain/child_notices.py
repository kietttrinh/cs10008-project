"""Prepare server notices for the child's change history.

Owner: SV-Client · Task: T-108
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import chain

from ogk_core.protocol import ipc
from ogk_core.protocol.messages import ChildNotice

ALLOWED_CODES: frozenset[str] = frozenset(
    {"device.clock_tamper_detected", "device.event_quota_exceeded", "device.profile_unbound"}
)
MAX_FUTURE = timedelta(hours=24)
OLDEST_NOTICE = datetime(2020, 1, 1, tzinfo=UTC)
"""Earlier than any real OGK notice. A lying server could send year 1 and break the sorting below."""
MAX_NOTICES = 50
MAX_ITEMS = 100


@dataclass(frozen=True, slots=True)
class Notice:
    """Keep only the time and code the tray needs to display a notice."""

    ts: datetime
    action_code: str


def clean(entries: Iterable[ChildNotice], *, now: datetime) -> tuple[tuple[Notice, ...], int]:
    """Use the caller's offset-aware server time to filter notices and count discarded entries."""
    if now.utcoffset() is None:
        # A naive "now" would be read as the PC's local clock, which the child can change.
        raise ValueError("now must carry a UTC offset")
    # Measure 24 elapsed hours in UTC so a bad server clock cannot crowd out local history.
    latest = now.astimezone(UTC) + MAX_FUTURE
    kept: list[Notice] = []
    dropped = 0
    for entry in entries:
        if len(kept) == MAX_NOTICES or entry.action_code not in ALLOWED_CODES or not _in_window(entry.ts, latest):
            dropped += 1
            continue
        kept.append(Notice(ts=entry.ts, action_code=entry.action_code))
    return tuple(kept), dropped


def _in_window(ts: datetime, latest: datetime) -> bool:
    """Accept a notice time between ``OLDEST_NOTICE`` and ``latest``, even for extreme input."""
    try:
        instant = ts.astimezone(UTC)  # year 1 with a positive offset overflows here
    except OverflowError:
        return False
    return OLDEST_NOTICE <= instant <= latest


def to_items(notices: Iterable[Notice]) -> tuple[ipc.AuditItemView, ...]:
    """Give the tray just the time and code, with empty fields for personal details."""
    return tuple(
        ipc.AuditItemView(ts=notice.ts, action_code=notice.action_code, actor_display="", target="", params={})
        for notice in notices
    )


def merge(
    local: Sequence[ipc.AuditItemView], server: Sequence[ipc.AuditItemView], *, limit: int = MAX_ITEMS
) -> tuple[ipc.AuditItemView, ...]:
    """Combine both sources into one newest-first history."""
    # A stable sort keeps ties in input order, so local items go first and each list keeps its own order.
    newest_first = sorted(chain(local, server), key=lambda item: item.ts.astimezone(UTC), reverse=True)
    return tuple(newest_first[: max(0, limit)])
