"""CONTRACT B — data the server hands to the dashboard templates.

Owner: SV-Server (produces the data) + SV-UI (displays it). Both must approve every change.
SV-UI builds the templates first from fixtures/*.json; SV-Server implements use cases returning exactly these classes.
Display strings do NOT live here — only codes (category, reason_code) that templates translate with t().
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

FIXTURES = Path(__file__).parent / "fixtures"


DevicePhase = Literal["IDLE", "ACTIVE", "WARNING", "GRACE", "LOCKED", "SUSPENDED_NO_UI"]


@dataclass(frozen=True)
class UsageItem:
    subject: str  # app name or eTLD+1
    category: str  # education | entertainment | social | games | adult | uncategorized
    seconds: int


@dataclass(frozen=True)
class RequestVM:
    id: str
    kind: Literal["more_time", "wrong_block"]
    subject: str | None
    minutes: int | None
    reason: Literal["homework", "unfinished", "other"] | None
    created_at: str  # ISO 8601; the template formats it with fmt.dt()
    status: Literal["pending", "approved", "rejected"]


@dataclass(frozen=True)
class DeviceVM:
    id: str
    hostname: str
    online: bool
    last_seen: str
    phase: DevicePhase | None = None  # None = unknown (server does not store device phase yet)
    policy_version: int | None = None  # None until the first heartbeat
    flags: list[str] = field(default_factory=list)
    number: int = 0  # "An's PC 1": fixed while the PC is paired with this child (T-095)


@dataclass(frozen=True)
class EnrollCodeVM:
    child_id: str
    code: str  # Crockford base32 grouped as XXXX-XXXX (9 chars), as returned by IssueEnrollCode
    expires_at: str


@dataclass(frozen=True)
class ChildSummaryVM:
    id: str
    name: str
    age_preset: str
    pending_request_count: int = 0
    online_device_count: int = 0


@dataclass(frozen=True)
class LayoutVM:
    children: list[ChildSummaryVM] = field(default_factory=list)
    active_child_id: str | None = None
    locale: Literal["vi", "en"] = "vi"


@dataclass(frozen=True)
class ChildTodayVM:
    child_id: str
    name: str
    used_sec: int
    quota_sec: int | None  # None: no policy yet; 0: the parent allows no time today (T-112)
    top_apps: list[UsageItem] = field(default_factory=list)
    top_domains: list[UsageItem] = field(default_factory=list)
    blocked_count: int = 0
    pending_requests: list[RequestVM] = field(default_factory=list)
    devices: list[DeviceVM] = field(default_factory=list)
    # False: no app_stop / domain_query row today, so the page says "no data yet" instead of 0 min (T-041).
    has_app_data: bool = True
    has_web_data: bool = True
    # T-104. `day`: ISO local day shown. `max_day`: the child's local today, the right end of the day strip.
    # `is_today` False: usage of a past day; quota, devices and commands describe now, so the page hides them.
    day: str = ""
    max_day: str = ""
    is_today: bool = True


@dataclass(frozen=True)
class WeekVM:
    child_id: str
    days: list[str]  # 7 ISO dates
    seconds_per_day: list[int]
    seconds_per_category: dict[str, int]
    has_app_data: bool = True  # False: no app_stop row in the 7 days (T-041)
    max_day: str = ""  # the child's local today: later days have not begun and do not count in the average (T-104)


@dataclass(frozen=True)
class ScheduleVM:
    child_id: str
    weekday_b64: str  # 42 byte base64 (ogk_core.domain.schedule)
    weekend_b64: str
    quota_weekday_min: int
    quota_weekend_min: int
    tz: str = "Asia/Ho_Chi_Minh"
    policy_version: int = 0
    category_budgets: dict[str, int | None] = field(default_factory=dict)


@dataclass(frozen=True)
class CategoryRuleVM:
    category: str
    verdict: Literal["allow", "block", "limit"]
    budget_min: int | None = None


@dataclass(frozen=True)
class AppRuleVM:
    """Matches PolicyApp (no row id; HTMX forms use key = sha256 when set, otherwise name)."""

    name: str
    category: str
    verdict: Literal["allow", "block", "limit"]
    sha256: str | None = None


@dataclass(frozen=True)
class DomainRuleVM:
    """Matches PolicyDomain (no row id; HTMX forms key by suffix)."""

    suffix: str
    category: str
    verdict: Literal["allow", "block", "limit"]


@dataclass(frozen=True)
class RulesPageVM:
    child_id: str
    policy_version: int
    safesearch: Literal["strict", "moderate", "off"] = "strict"
    categories: list[CategoryRuleVM] = field(default_factory=list)
    apps: list[AppRuleVM] = field(default_factory=list)
    domains: list[DomainRuleVM] = field(default_factory=list)


@dataclass(frozen=True)
class AuditEntryVM:
    seq: int
    ts: str
    actor_display: str | None  # None when actor_role == "system" (template shows translated "System")
    actor_role: str
    action_code: str
    target: str = ""  # may be empty when the target device was deleted
    ip: str | None = None  # None when rendered for child-view
    old_summary: dict[str, Any] = field(default_factory=dict)
    new_summary: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AuditPageVM:
    child_id: str
    entries: list[AuditEntryVM] = field(default_factory=list)
    chain_valid: bool = True
    # ``seq`` of the last entry when older rows exist: pass it as ``before_seq`` for the next page (T-047 D4)
    next_before_seq: int | None = None


@dataclass(frozen=True)
class LoginVM:
    error_code: str | None = None
    locked_until: str | None = None
    require_totp: bool = False  # the password was right, ask for the code only: POST /auth/login/code (T-099)
    csrf_token: str = ""  # pre-session token for <meta name="csrf-token"> → X-CSRF-Token of the login POST (T-050)
    registration_open: bool = False  # show "Create an account" (T-085 §3.4: open and SMTP configured)
    password_reset_available: bool = False  # show "Forgot your password?" (T-085: SMTP configured)


@dataclass(frozen=True)
class SecurityVM:
    """Two-step verification on ``/security`` (T-099); template: SV-UI. Never a secret or a code."""

    totp_enabled: bool = False
    enabled_at: str | None = None  # ISO 8601, UTC; the page formats it with ``tr.dt()``
    recovery_codes_left: int = 0


@dataclass(frozen=True)
class AnonymousFormVM:
    """The four T-085 pages (register, complete signup, forgot and reset password); templates: T-096.

    ``csrf_token`` goes into ``<meta name="csrf-token">`` and is sent back as ``X-CSRF-Token``;
    ``link_minutes`` is the lifetime of the mailed link; the limits mirror the server's checks.
    """

    csrf_token: str
    link_minutes: int = 15
    password_min: int = 10
    password_max: int = 128
    name_max: int = 32


@dataclass(frozen=True)
class PairedPcVM:
    """One PC under one child; a shared PC is listed under each child, with that child's number (T-095)."""

    device_id: str
    number: int  # shown as "An's PC 1"; fixed while the PC is paired with this child
    online: bool
    last_seen: str  # ISO 8601; "" before the first heartbeat
    only_child: bool  # True: removing this child leaves the PC without any, so OGK stops managing it
    flags: list[str] = field(default_factory=list)  # warnings of the last heartbeat, like ``DeviceVM.flags`` (T-123)


@dataclass(frozen=True)
class ChildProfileVM:
    id: str
    name: str
    age_preset: str
    pcs: list[PairedPcVM] = field(default_factory=list)


@dataclass(frozen=True)
class PendingCleanupVM:
    """A child removed from a PC that has not confirmed the clean-up. Never say "erased" (T-094)."""

    device_id: str
    child_name: str | None  # None: the child no longer exists
    removed_at: str


@dataclass(frozen=True)
class ProfilesPageVM:
    """The "Child profiles" page of the whole family (T-095)."""

    children: list[ChildProfileVM]  # by name
    cleanups: list[PendingCleanupVM]  # oldest first
    birth_years: list[int]  # what ``POST /children`` accepts now, newest first
    child_consent_max_birth_year: int  # born then or earlier: ask for the child's own consent (T-123)
    child_limit: int
    consent_version: str  # send it back unchanged in ``POST /enroll-codes``
    tz: str  # the zone to show the times in


@dataclass(frozen=True)
class ToastVM:
    level: Literal["info", "success", "warning", "error"]
    message_key: str
    params: dict[str, str | int] = field(default_factory=dict)


def load_child_today(name: str = "child_today.json") -> ChildTodayVM:
    d = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return ChildTodayVM(
        **{k: v for k, v in d.items() if k not in ("top_apps", "top_domains", "pending_requests", "devices")},
        top_apps=[UsageItem(**x) for x in d["top_apps"]],
        top_domains=[UsageItem(**x) for x in d["top_domains"]],
        pending_requests=[RequestVM(**x) for x in d["pending_requests"]],
        devices=[DeviceVM(**x) for x in d["devices"]],
    )


def load_week(name: str = "week.json") -> WeekVM:
    d = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return WeekVM(**d)


def load_schedule(name: str = "schedule.json") -> ScheduleVM:
    d = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return ScheduleVM(**d)


def load_rules(name: str = "rules.json") -> RulesPageVM:
    d = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return RulesPageVM(
        child_id=d["child_id"],
        policy_version=d["policy_version"],
        safesearch=d.get("safesearch", "strict"),
        categories=[CategoryRuleVM(**x) for x in d.get("categories", [])],
        apps=[AppRuleVM(**x) for x in d.get("apps", [])],
        domains=[DomainRuleVM(**x) for x in d.get("domains", [])],
    )


def load_audit(name: str = "audit.json") -> AuditPageVM:
    d = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return AuditPageVM(
        child_id=d["child_id"],
        entries=[AuditEntryVM(**x) for x in d.get("entries", [])],
        chain_valid=d.get("chain_valid", True),
        next_before_seq=d.get("next_before_seq"),
    )
