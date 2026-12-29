"""The links of the dashboard shell, so one template serves the real pages and the demo pages.

``base.html`` never writes a page address itself: a demo link in a real page would lead a parent to
fixtures (spec T-104 §2.1). ``safe_page_after_login`` is the allowlist for ``/login?next=``.

Owner: SV-Server · Task: T-095, T-104, T-123, T-127
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Literal

from ogk_server.web.i18n import safe_next_url

Section = Literal["today", "week", "schedule", "rules", "audit"]
HOME = "/"
PROFILES = "/children"  # the "Child profiles" page of the family (T-095)
_PAGE = re.compile(
    r"(/children/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/(today|week|schedule|rules|audit)|/security)(\?.*)?"
)


@dataclass(frozen=True)
class NavUrls:
    today: str
    week: str
    schedule: str
    rules: str
    home: str = HOME
    profiles: str = ""
    security: str = ""
    audit: str = ""  # empty on the demo pages: they have no log
    picker: str = ""  # the child picker alone, refreshed by child_picker.js; empty on the demo pages (T-127)
    children: dict[str, str] = field(default_factory=dict)  # child id → the same section for that child


DEMO_URLS = NavUrls(
    today="/web/demo/today",
    week="/web/demo/report-week",
    schedule="/web/demo/schedule",
    rules="/web/demo/rules",
    home="/web/demo/today",
)


def page_url(child_id: str, section: Section) -> str:
    return f"/children/{child_id}/{section}"


def urls_for(child_id: str, section: Section, all_children: Iterable[str]) -> NavUrls:
    """The nav of ``child_id``'s pages; choosing another child keeps the section."""
    return NavUrls(
        today=page_url(child_id, "today"),
        week=page_url(child_id, "week"),
        schedule=page_url(child_id, "schedule"),
        rules=page_url(child_id, "rules"),
        profiles=PROFILES,
        security="/security",
        audit=page_url(child_id, "audit"),
        picker=f"/children/{child_id}/picker?section={section}",
        children={other: page_url(other, section) for other in all_children},
    )


def safe_page_after_login(raw: str | None) -> str:
    """``raw`` if it is one of the dashboard's own pages, else the home page (no open redirect)."""
    target = safe_next_url(raw, fallback=HOME)
    return target if target == PROFILES or _PAGE.fullmatch(target) else HOME
