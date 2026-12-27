"""CONTRACT A — messages between ogk-tray (SV-UI) and ogk-service (SV-Client) over a named pipe.

Owner: SV-Client + SV-UI (both must approve every change).
Framing: 4-byte big-endian length + UTF-8 JSON, at most 64 KB.
Principle: the tray has NO decision rights — it only sends requests/observations;
every unlock comes from a server-signed command.
"""

from __future__ import annotations

import struct
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, TypeAdapter, model_validator

MAX_FRAME = 64 * 1024
CategoryKey = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
RequestReason = Literal["homework", "unfinished", "other"]


class _Msg(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# ---------- service → tray ----------
class StatusUpdate(_Msg):
    type: Literal["status"] = "status"
    phase: Literal["IDLE", "ACTIVE", "WARNING", "GRACE", "LOCKED", "SUSPENDED_NO_UI"]
    remaining_sec: int = Field(ge=0)
    quota_sec: int = Field(ge=0)
    budgets: dict[str, int] = {}  # category → seconds left
    policy_version: int = 0
    mode: Literal["normal", "offline", "degraded_safe"] = "normal"


class Warn(_Msg):
    type: Literal["warn"] = "warn"
    minutes_left: int = Field(ge=0, le=60)


class DecisionView(_Msg):
    """A Decision as CODES so the tray translates it itself with i18n.render_decision()."""

    kind: Literal["app", "domain", "schedule", "quota"]
    subject: str = Field(max_length=253)
    reason_code: str = Field(max_length=64)
    category: str = Field(max_length=32)
    set_by: str = Field(max_length=64)
    minutes: int | None = None


class ShowBlocked(_Msg):
    type: Literal["blocked"] = "blocked"
    decision: DecisionView


class GraceStart(_Msg):
    type: Literal["grace"] = "grace"
    seconds: int = Field(ge=0, le=300)
    decision: DecisionView


class LockNow(_Msg):
    type: Literal["lock"] = "lock"
    decision: DecisionView


class ShowLockScreen(_Msg):
    """Show the full-screen lock (overlay mode). `generation` names this announcement."""

    type: Literal["lock_screen"] = "lock_screen"
    generation: int = Field(ge=1)
    decision: DecisionView


class ClearLockScreen(_Msg):
    """Dismiss the lock screen up to `generation`; 0 is sent when nothing was ever locked."""

    type: Literal["lock_clear"] = "lock_clear"
    generation: int = Field(ge=0)


class TodayItem(_Msg):
    subject: str = Field(max_length=253)
    category: str = Field(max_length=32)
    seconds: int = Field(ge=0)


class TodayReport(_Msg):
    type: Literal["today"] = "today"
    items: list[TodayItem] = Field(max_length=200)


class RequestUpdate(_Msg):
    type: Literal["request_update"] = "request_update"
    request_id: str = Field(max_length=64)
    status: Literal["pending", "approved", "rejected"]
    kind: Literal["more_time", "wrong_block"] | None = None
    subject: str = Field(default="", max_length=253)
    minutes: int | None = None
    reason_code: str = Field(default="", max_length=64)


class RuleItemView(_Msg):
    """One website or app rule. `block` already includes a limited rule whose whole category is blocked."""

    subject: str = Field(max_length=255)  # site name or exe name, never a URL or a path
    category: str = Field(max_length=32)
    verdict: Literal["allow", "block", "limit"]


class RulesSummary(_Msg):
    """The rules in force for the child at the PC, from the signed policy.

    `apps_hidden` and `sites_hidden` count the rules that are not listed: names in the `adult`
    category (never sent to a child) and rows that do not fit the message.
    """

    type: Literal["rules"] = "rules"
    quota_weekday_min: int = Field(ge=0, le=1440)
    quota_weekend_min: int = Field(ge=0, le=1440)
    weekday_b64: str = Field(min_length=56, max_length=56)
    weekend_b64: str = Field(min_length=56, max_length=56)
    category_budgets: dict[CategoryKey, Annotated[int, Field(ge=0, le=1440)] | None] = Field(
        default_factory=dict, max_length=64
    )
    category_verdicts: dict[CategoryKey, Literal["allow", "block", "limit"]] = Field(
        default_factory=dict, max_length=64
    )
    safesearch: Literal["strict", "moderate", "off"] = "strict"
    set_by: str = Field(max_length=64)
    updated_at: AwareDatetime
    apps: list[RuleItemView] = Field(default_factory=list, max_length=100)
    sites: list[RuleItemView] = Field(default_factory=list, max_length=200)
    apps_hidden: int = Field(default=0, ge=0)
    sites_hidden: int = Field(default=0, ge=0)


class AuditItemView(_Msg):
    ts: AwareDatetime
    actor_display: str = Field(max_length=64)
    action_code: str = Field(max_length=64)
    target: str = Field(default="", max_length=253)
    params: dict[str, str | int | bool | None] = {}


class PolicyChanges(_Msg):
    """Signed policy diffs and verified commands, computed and stored locally;
    the server audit_log is the official record (max 100 items)."""

    type: Literal["changes"] = "changes"
    items: list[AuditItemView] = Field(default_factory=list, max_length=100)


# ---------- tray → service ----------
class Hello(_Msg):
    type: Literal["hello"] = "hello"
    session_id: int = Field(ge=0)
    tray_version: str = Field(max_length=32)


class InputActivity(_Msg):
    type: Literal["input"] = "input"
    idle_sec: int = Field(ge=0)


class ForegroundApp(_Msg):
    type: Literal["foreground"] = "foreground"
    exe: str = Field(max_length=260, pattern=r"^[^\\/:*?\"<>|]+\.exe$")  # exe name ONLY (NT2)


class ChildRequest(_Msg):
    type: Literal["child_request"] = "child_request"
    kind: Literal["more_time", "wrong_block"]
    subject: str = Field(default="", max_length=253)
    minutes: int = Field(default=0, ge=0, le=120)
    reason: RequestReason | None = None

    @model_validator(mode="after")
    def _reason_only_for_more_time(self) -> ChildRequest:
        if self.kind == "wrong_block" and self.reason is not None:
            raise ValueError("reason is only allowed for more_time requests")
        return self


class QueryView(_Msg):
    type: Literal["query"] = "query"
    view: Literal["today", "rules", "changes"]


class LockScreenShown(_Msg):
    """The tray confirms that the lock screen of `generation` is visible. It grants nothing."""

    type: Literal["lock_shown"] = "lock_shown"
    generation: int = Field(ge=1)


ServiceToTray = Annotated[
    StatusUpdate
    | Warn
    | ShowBlocked
    | GraceStart
    | LockNow
    | TodayReport
    | RequestUpdate
    | RulesSummary
    | PolicyChanges
    | ShowLockScreen
    | ClearLockScreen,
    Field(discriminator="type"),
]
TrayToService = Annotated[
    Hello | InputActivity | ForegroundApp | ChildRequest | QueryView | LockScreenShown,
    Field(discriminator="type"),
]
_S2T: TypeAdapter[ServiceToTray] = TypeAdapter(ServiceToTray)
_T2S: TypeAdapter[TrayToService] = TypeAdapter(TrayToService)


def frame(msg: _Msg) -> bytes:
    body = msg.model_dump_json().encode("utf-8")
    if len(body) > MAX_FRAME:
        raise ValueError("IPC message too large")
    return struct.pack("!I", len(body)) + body


def read_length(header: bytes) -> int:
    n = int(struct.unpack("!I", header)[0])
    if n > MAX_FRAME:
        raise ValueError("IPC frame too large")
    return n


def parse_from_service(body: bytes) -> ServiceToTray:
    return _S2T.validate_json(body)


def parse_from_tray(body: bytes) -> TrayToService:
    """Used by the service: unknown message / extra field → ValidationError → ignore and log."""
    return _T2S.validate_json(body)
