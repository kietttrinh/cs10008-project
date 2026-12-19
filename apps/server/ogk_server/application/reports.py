"""Pure helpers of the daily/weekly report: the local day of an event, the category of a subject at
read time (spec T-041 §3.4) and the top-N order. The use cases that return the view models
(``GetChildToday``, ``GetWeekReport``) are in ``web/reports.py``, because ``application`` may not
import ``web`` (import-linter, 02 §3).

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ogk_server.application.policy_edit import DEFAULT_TZ

UNCATEGORIZED = "uncategorized"
CATEGORIES = ("education", "entertainment", "social", "games", "adult", UNCATEGORIZED)  # F2.4, as week.json
TOP_N = 10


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
