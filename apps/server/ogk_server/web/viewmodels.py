"""CONTRACT B — data the server hands to the dashboard templates.

Owner: SV-Server (produces the data) + SV-UI (displays it). Both must approve every change.
SV-UI builds the templates first from fixtures/*.json; SV-Server implements use cases returning exactly these classes.
Display strings do NOT live here — only codes (category, reason_code) that templates translate with t().
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

FIXTURES = Path(__file__).parent / "fixtures"


@dataclass(frozen=True)
class UsageItem:
    subject: str  # app name or eTLD+1
    category: str  # education | entertainment | social | games | adult | uncategorized
    seconds: int


@dataclass(frozen=True)
class RequestVM:
    id: str
    kind: Literal["more_time", "wrong_block"]
    subject: str
    minutes: int
    note: str
    created_at: str  # ISO 8601; the template formats it with fmt.dt()
    status: Literal["pending", "approved", "denied"]


@dataclass(frozen=True)
class DeviceVM:
    id: str
    hostname: str
    online: bool
    last_seen: str


@dataclass(frozen=True)
class ChildTodayVM:
    child_id: str
    name: str
    used_sec: int
    quota_sec: int
    top_apps: list[UsageItem] = field(default_factory=list)
    top_domains: list[UsageItem] = field(default_factory=list)
    blocked_count: int = 0
    pending_requests: list[RequestVM] = field(default_factory=list)
    devices: list[DeviceVM] = field(default_factory=list)


@dataclass(frozen=True)
class WeekVM:
    child_id: str
    days: list[str]  # 7 ISO dates
    seconds_per_day: list[int]
    seconds_per_category: dict[str, int]


@dataclass(frozen=True)
class ScheduleVM:
    child_id: str
    weekday_b64: str  # 42 byte base64 (ogk_core.domain.schedule)
    weekend_b64: str
    quota_weekday_min: int
    quota_weekend_min: int


def load_child_today(name: str = "child_today.json") -> ChildTodayVM:
    d = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return ChildTodayVM(
        **{k: v for k, v in d.items() if k not in ("top_apps", "top_domains", "pending_requests", "devices")},
        top_apps=[UsageItem(**x) for x in d["top_apps"]],
        top_domains=[UsageItem(**x) for x in d["top_domains"]],
        pending_requests=[RequestVM(**x) for x in d["pending_requests"]],
        devices=[DeviceVM(**x) for x in d["devices"]],
    )
