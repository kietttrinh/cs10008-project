"""Agent ↔ server contract (docs/02 §6). Owner: SV-Server · Review: SV-Client.

Changing this file → use the ogk-protocol-change skill, label `protocol`.
"""

from __future__ import annotations

import base64
import re
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    StrictInt,
    ValidationInfo,
    field_validator,
    model_serializer,
    model_validator,
)

from ogk_core.domain.events import UsageEvent
from ogk_core.domain.policy import HOSTNAME_MAX_LENGTH, HOSTNAME_PATTERN, ProcessInfo
from ogk_core.domain.schedule import B64_LENGTH, MINUTES_PER_DAY

# ---------- wire types shared by several messages ----------
_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})$")


def _rfc3339_only(value: object) -> object:
    """Let only a ``datetime`` or an RFC 3339 text through to ``AwareDatetime``.

    Pydantic, even in strict mode, reads a number or a digit string such as ``"0"`` as a Unix time
    (1970-01-01): a broken server would silently reset the agent's trusted clock.
    """
    if isinstance(value, datetime) or (isinstance(value, str) and _RFC3339.match(value)):
        return value
    raise ValueError("expected an RFC 3339 date-time with a UTC offset")


ServerTime = Annotated[AwareDatetime, BeforeValidator(_rfc3339_only)]
"""Server wall time sent to the agent: RFC 3339 text with an offset, never a number."""
Lifetime = Annotated[StrictInt, Field(ge=1)]
"""Whole seconds: ``true``, ``"900"`` and ``900.0`` are rejected instead of converted."""


# ---------- heartbeat (F4.6, T-012) ----------
HeartbeatFlag = Literal[
    "clock_tamper",  # trusted time and the PC clock disagree by > 120 s (F1.5)
    "tls_pin_mismatch",  # the server certificate key is not in the pin set
    "policy_expired",
    "tray_unavailable",  # NT1: no tray, so the agent stopped enforcing
    "policy_invalid",
    "policy_cache_error",
    "state_corrupt",
    "state_tampered",
]
"""Warnings the agent reports. Agreed with SV-Client; a new one is added here and deployed on the server first."""

INT32_MAX = 2**31 - 1  # policy.version is a 32-bit column; also caps counters that are never stored
CATEGORY_PATTERN = r"^[a-z][a-z0-9_]{0,31}$"  # same rule as a policy budget's category
AGENT_VERSION_PATTERN = r"^[0-9A-Za-z.+-]{1,32}$"  # e.g. "1.2.3", "0.1.0+dev"; stored on the device row
MAX_BUDGET_ENTRIES = 64  # a policy has at most 64 budgets
MAX_PROFILES_PER_DEVICE = 3  # children one PC may serve (spec T-084 D9); caps both version maps
CONTRACT_VERSION = 2  # heartbeat contract this server speaks (spec T-084 §3.2); 1 = before several profiles
MAX_BATCH_EVENTS = 500  # events in one POST /events:batch, so also the length of each receipt list

Category = Annotated[str, Field(pattern=CATEGORY_PATTERN)]
DaySeconds = Annotated[int, Field(ge=0, le=86_400)]
PolicyVersion = Annotated[StrictInt, Field(ge=0, le=INT32_MAX)]
"""A policy version on the wire: ``true``, ``"5"`` and ``5.0`` are rejected; 0 means "no policy"."""


class Heartbeat(BaseModel):
    """What the agent reports about every minute (02 §6.1). Server input → ``extra="forbid"`` and bounded.

    Only ``agent_version``, ``flags`` and the policy versions are stored (overwritten, PRIVACY.md);
    the other fields are validated, never stored.

    Several profiles on one PC (spec T-084 §3.2): a PC that never had a second profile omits
    ``active_child_id`` and ``policy_versions``. Otherwise ``policy_versions`` maps each child the
    agent holds to its applied version (≤ ``MAX_PROFILES_PER_DEVICE``), and ``policy_version`` /
    ``state`` / ``used_today_sec`` / ``budget_used`` describe ``active_child_id`` (``None`` when no
    mapped child is active). Absent (``None``) and empty (``{}``) differ on purpose, and the two
    fields are a pair: the serializer keeps ``active_child_id`` only when it was set. An empty map
    is a hint that the PC serves no child: it only pauses sync and never erases or revokes anything;
    erasure needs the signed ``deprovision`` command (T-084 §3.10, T-094). ``active_child_id`` is never
    stored; each version of ``policy_versions`` overwrites that binding's ``last_policy_version``, and
    the scalar ``policy_version`` is stored only for a PC with one bound child (T-094).
    """

    model_config = ConfigDict(extra="forbid")
    device_id: uuid.UUID
    agent_version: str = Field(pattern=AGENT_VERSION_PATTERN)
    policy_version: int = Field(ge=0, le=INT32_MAX)
    state: Literal["IDLE", "ACTIVE", "WARNING", "GRACE", "LOCKED", "SUSPENDED_NO_UI"]
    used_today_sec: DaySeconds
    budget_used: dict[Category, DaySeconds] = Field(default_factory=dict, max_length=MAX_BUDGET_ENTRIES)
    outbox_len: int = Field(ge=0, le=INT32_MAX)
    mono_uptime_sec: int = Field(ge=0, le=INT32_MAX)
    wall_clock_skew_sec: int = Field(
        ge=-INT32_MAX, le=INT32_MAX
    )  # diagnostic, not stored; a huge skew must still arrive
    flags: list[HeartbeatFlag] = Field(default_factory=list, max_length=16)
    active_child_id: uuid.UUID | None = None
    policy_versions: dict[uuid.UUID, PolicyVersion] | None = Field(default=None, max_length=MAX_PROFILES_PER_DEVICE)

    @field_validator("flags")
    @classmethod
    def _flags_are_unique(cls, flags: list[HeartbeatFlag]) -> list[HeartbeatFlag]:
        if len(set(flags)) != len(flags):
            raise ValueError("duplicate_flag")
        return flags

    @model_serializer(mode="wrap")
    def _omit_the_unused_profile_fields(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """A PC with one profile sends today's bytes: the two new keys appear only when they carry something.

        The agent dumps the whole model, so without this every beat would grow by ~45 bytes of ``null``.
        ``active_child_id: null`` is kept only when it was set explicitly: it means "no mapped child is
        active", while a missing key means "revision 1 agent" to the server (``model_fields_set``).
        """
        data: dict[str, Any] = handler(self)
        if self.policy_versions is None:
            data.pop("policy_versions", None)
            if self.active_child_id is None:
                data.pop("active_child_id", None)
        elif "active_child_id" not in self.model_fields_set:
            data.pop("active_child_id", None)
        return data


class HeartbeatResponse(BaseModel):
    """The server's answer. Read by the agent → ``extra="ignore"``: an old agent tolerates new fields.

    ``next_heartbeat_sec`` is sent only when the server overrides the agent's own 55 ± 5 s jitter
    (the server serializes with ``exclude_unset``; the agent checks ``model_fields_set``).
    ``latest_policy_versions`` (spec T-084 §3.2) is the authoritative list of the children bound to
    the device and their latest versions; it is set when the request carried ``policy_versions`` and
    always for an idle device (``{}``, T-084 §3.10). Unset for a single-profile agent.
    ``contract`` is the heartbeat contract the server speaks: the server always sets
    ``CONTRACT_VERSION``; an older server omits it, which reads as 1, so an agent sends the map only
    after it has seen ``contract >= 2`` (T-084 §3.2).
    """

    model_config = ConfigDict(extra="ignore")  # the agent tolerates new fields from the server
    server_time: ServerTime
    latest_policy_version: int
    pending_commands: list[dict[str, Any]] = []
    next_heartbeat_sec: int = 55
    latest_policy_versions: dict[uuid.UUID, int] | None = None
    contract: StrictInt = Field(default=1, ge=1)


# ---------- child notices (NT5, T-108) ----------
class ChildNotice(BaseModel):
    """A notice's time and code. Read by the agent → ``extra="ignore"`` to discard added server fields."""

    model_config = ConfigDict(extra="ignore")
    ts: ServerTime
    action_code: str = Field(min_length=1, max_length=64)


class ChildNoticesPage(BaseModel):
    """The server's list of notices. Read by the agent → ``extra="ignore"`` so new page fields can be skipped."""

    model_config = ConfigDict(extra="ignore")
    # Required on purpose: a "{}" body must be refused, not read as "the server recorded nothing".
    entries: list[ChildNotice] = Field(max_length=50)


# ---------- signed policy body (F4.3; T-010 model, shared since T-012) ----------
# The server builds and signs it, the agent verifies then parses it (`domain.policy_parser`).
# Every field is signed through JCS(body), so a new field needs `schema_version` 2 and a Client
# parser change first: the agent rejects unknown fields.
_Identifier = Annotated[str, Field(min_length=1, max_length=128)]
_Timestamp = Annotated[str, Field(min_length=1, max_length=64)]
_Quota = Annotated[int, Field(ge=0, le=MINUTES_PER_DAY)]
_EncodedSchedule = Annotated[str, Field(min_length=B64_LENGTH, max_length=B64_LENGTH)]
_Hash = Annotated[str, Field(pattern=r"^[0-9a-fA-F]{64}$"), AfterValidator(str.lower)]
_VerdictText = Literal["allow", "block", "limit"]
_Hostname = Annotated[str, Field(min_length=1, max_length=HOSTNAME_MAX_LENGTH, pattern=HOSTNAME_PATTERN)]


class _SignedWireModel(BaseModel):
    # Signed fields must already have the right types, since coercion can change their meaning.
    model_config = ConfigDict(extra="forbid", strict=True)


class PolicyQuota(_SignedWireModel):
    weekday: _Quota
    weekend: _Quota


class PolicySchedule(_SignedWireModel):
    """Two whole 7×48 weeks, base64 (decided in T-012 §8 Q1: kept as merged in T-010)."""

    weekday: _EncodedSchedule
    weekend: _EncodedSchedule


class PolicyBudget(_SignedWireModel):
    category: Category
    minutes: _Quota | None


class PolicyApp(_SignedWireModel):
    sha256: _Hash | None = None
    name: Annotated[str, Field(max_length=255)]
    category: Category
    verdict: _VerdictText

    @field_validator("name")
    @classmethod
    def _file_name(cls, name: str) -> str:
        # A name-only rule must use the same file name format as the process it can match.
        return ProcessInfo(name, None).exe_name


class PolicyDomain(_SignedWireModel):
    suffix: _Hostname
    category: Category
    verdict: _VerdictText


class PolicySetBy(_SignedWireModel):
    display: Annotated[str, Field(min_length=1, max_length=64)]
    at: _Timestamp

    @field_validator("display")
    @classmethod
    def _nonblank_display(cls, display: str) -> str:
        # A restriction needs a visible name so the child knows who set it.
        if not display.strip():
            raise ValueError("display must contain a visible name")
        return display


class PolicyBody(_SignedWireModel):
    schema_version: Annotated[int, Field(ge=1, le=1)] = 1
    policy_id: _Identifier
    child_id: _Identifier
    version: Annotated[int, Field(ge=1)]
    issued_at: _Timestamp
    expires_at: _Timestamp
    # An IANA name only (letters, digits, "_", "+", "-", up to three "/" parts). The pattern also keeps
    # hostile text out of `ZoneInfo`, which on Windows turns it into a file path and can fail with
    # PermissionError or OSError instead of a "not found" error (found by the fuzz test on Windows).
    tz: Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_+\-]*(/[A-Za-z0-9_+\-]+){0,2}$", max_length=64)]
    quota_min: PolicyQuota
    schedule: PolicySchedule
    budgets: Annotated[list[PolicyBudget], Field(max_length=MAX_BUDGET_ENTRIES)]
    apps: Annotated[list[PolicyApp], Field(max_length=2000)]
    domains: Annotated[list[PolicyDomain], Field(max_length=20000)]
    category_verdicts: dict[Category, _VerdictText]
    safesearch: Literal["off", "moderate", "strict"]
    set_by: PolicySetBy

    @field_validator("budgets")
    @classmethod
    def _unique_budget_categories(cls, budgets: list[PolicyBudget]) -> list[PolicyBudget]:
        """Reject competing limits so the order of entries cannot decide a child's allowance."""
        if len({budget.category for budget in budgets}) != len(budgets):
            raise ValueError("each category must have at most one budget")
        return budgets


class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[UsageEvent] = Field(max_length=MAX_BATCH_EVENTS)


class EventBatchReceipt(BaseModel):
    """The answer to ``POST /events:batch``, by ``eid``. Read by the agent → ``extra="ignore"``.

    ``rejected`` (spec T-084 §3.2) lists rows the server will never store: a child not bound to the
    device (``child_not_bound``), or a ``ts`` without UTC offset, more than 10 minutes ahead or older
    than 90 days (``ts_out_of_window``, spec T-040 Q1). The agent drops them for good instead of
    retrying, so one stale row never blocks a sibling's uploads. An older agent ignores the key.
    Filled by T-040.
    """

    model_config = ConfigDict(extra="ignore")
    accepted: list[uuid.UUID] = Field(max_length=MAX_BATCH_EVENTS)
    duplicate: list[uuid.UUID] = Field(max_length=MAX_BATCH_EVENTS)
    rejected: list[uuid.UUID] = Field(default_factory=list, max_length=MAX_BATCH_EVENTS)


class SignedEnvelope(BaseModel):
    """Wraps every signed policy/command: Ed25519 signature over JCS(body)."""

    model_config = ConfigDict(extra="forbid")
    body: dict[str, Any]
    alg: Literal["Ed25519"] = "Ed25519"
    kid: str
    sig: str  # base64


# ---------- pairing (F4.5, T-011) ----------
CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # Base32 without I, L, O, U  # pragma: allowlist secret
ENROLL_CODE_LEN = 8  # 40 random bits, shown to the parent as XXXX-XXXX
_CROCKFORD_LOOK_ALIKES = str.maketrans({"O": "0", "I": "1", "L": "1"})
ED25519_PUBKEY_B64 = r"^[A-Za-z0-9+/]{43}=$"  # standard base64 of exactly 32 bytes
JWT_PATTERN = r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$"  # header.payload.signature (base64url)
REFRESH_PATTERN = r"^[A-Za-z0-9_-]{43}$"  # secrets.token_urlsafe(32): 256 bits, never padded
KID_PATTERN = r"^[A-Za-z0-9._-]{1,32}$"  # key id, e.g. "srv-2026-11"; policy.kid is String(32)


def normalize_enroll_code(typed: str) -> str:
    """Canonical form of a pairing code as typed by a parent: ``"k7qm-2xpa"`` → ``"K7QM2XPA"``.

    Accepts any case, surrounding whitespace, one hyphen in the middle, and the Crockford
    look-alikes O→0, I/L→1. The server hashes this canonical form; the agent installer uses
    the same function, so both sides always agree. Raises ``ValueError("invalid_enroll_code")``.
    """
    code = typed.strip().upper()
    if len(code) == ENROLL_CODE_LEN + 1 and code[ENROLL_CODE_LEN // 2] == "-":
        code = code[: ENROLL_CODE_LEN // 2] + code[ENROLL_CODE_LEN // 2 + 1 :]
    code = code.translate(_CROCKFORD_LOOK_ALIKES)
    if len(code) != ENROLL_CODE_LEN or any(ch not in CROCKFORD_ALPHABET for ch in code):
        raise ValueError("invalid_enroll_code")
    return code


class EnrollRequest(BaseModel):
    """``POST /api/v1/enroll`` — sent once by the agent to pair this PC (account) with a child.

    ``code`` is a secret until it is used: it is excluded from ``repr()`` so loggers never print it.
    No hostname, MAC or serial is sent (NT2); the device is identified by ``fingerprint_hash`` only.
    """

    model_config = ConfigDict(extra="forbid")
    code: str = Field(max_length=16, repr=False)  # normalized to the canonical 8 characters
    fingerprint_hash: str = Field(pattern=r"^[0-9a-f]{64}$")  # SHA-256 hexdigest computed by the agent
    agent_pubkey: str = Field(pattern=ED25519_PUBKEY_B64)  # the agent's own Ed25519 public key

    @field_validator("code")
    @classmethod
    def _canonical_code(cls, value: str) -> str:
        return normalize_enroll_code(value)

    def agent_pubkey_bytes(self) -> bytes:
        """The raw 32-byte Ed25519 public key (the pattern guarantees exactly 32 bytes)."""
        return base64.b64decode(self.agent_pubkey, validate=True)


class TokenPair(BaseModel):
    """Device credentials returned by ``/enroll`` and ``/token/refresh`` (04 §5.3).

    Read by the agent → ``extra="ignore"``: an old agent tolerates fields a newer server adds.
    Both tokens are bearer secrets: excluded from ``repr()`` so they never end up in a log line.
    Lifetimes are strict integer seconds (no floats, no bools, no strings in the protocol).
    """

    model_config = ConfigDict(extra="ignore")
    access_token: str = Field(max_length=2048, pattern=JWT_PATTERN, repr=False)  # EdDSA JWT ≈ 330 B
    access_expires_in: Lifetime  # 900 s
    refresh_token: str = Field(pattern=REFRESH_PATTERN, repr=False)
    refresh_expires_in: Lifetime  # 30 days


class EnrollResponse(TokenPair):
    """``201`` reply to ``POST /api/v1/enroll``: who this device is, its tokens, and the key to pin.

    ``server_pubkey``/``kid`` verify signed policies and commands (Ed25519, ADR-0002); the agent
    pins them. ``server_time`` seeds the agent's trusted clock (days are counted by server time).
    The policy itself is fetched right after with ``GET /policy`` (T-012); adding it here later
    as an optional field stays backward compatible.
    """

    device_id: uuid.UUID
    child_id: uuid.UUID
    server_pubkey: str = Field(pattern=ED25519_PUBKEY_B64)
    kid: str = Field(pattern=KID_PATTERN)
    server_time: ServerTime

    def server_pubkey_bytes(self) -> bytes:
        """The raw 32-byte Ed25519 public key of the server (the pattern guarantees 32 bytes)."""
        return base64.b64decode(self.server_pubkey, validate=True)


class ProfileBindRequest(BaseModel):
    """``POST /api/v1/devices/{did}/profiles``: a paired PC trades a pairing code for one more child (T-110).

    Same code and same normalization as ``EnrollRequest``. No Windows account name or SID is sent: the
    account → child map stays on the PC (T-084 §3.3). ``code`` is excluded from ``repr()``.
    """

    model_config = ConfigDict(extra="forbid")
    code: str = Field(max_length=16, repr=False)

    @field_validator("code")
    @classmethod
    def _canonical_code(cls, value: str) -> str:
        return normalize_enroll_code(value)


class ProfileBindResponse(BaseModel):
    """``201`` (bound now) or ``200`` (already bound); the agent then calls ``GET /policy?child_id=``."""

    model_config = ConfigDict(extra="ignore")
    child_id: uuid.UUID


class TokenRefreshRequest(BaseModel):
    """``POST /api/v1/token/refresh`` — trade a refresh token for a new ``TokenPair`` (04 §5.3).

    Each refresh token works once: the reply carries a new one in the same family. Reusing an old
    token revokes the whole family and the device (pen-test S7). Every failure (unknown, expired,
    reused, revoked device) is the same ``401 invalid_refresh``, so a thief learns nothing.
    There is no ``device_id``: the server finds the device from the stored token hash, never from
    the body (anti-IDOR). The token is a 30-day bearer secret, so it never appears in ``repr()``.
    """

    model_config = ConfigDict(extra="forbid")
    refresh_token: str = Field(pattern=REFRESH_PATTERN, repr=False)


# ---------- urgent commands (F4.2, T-044) ----------
COMMAND_KINDS = ("lock", "unlock", "add_minutes", "refresh_policy", "purge")
"""Kinds the server may create; the agent's registry and ``infra.models`` keep the same list (a test checks it)."""
REQUEST_DECIDED = "request_decided"
"""The parent's (or the expiry's) answer to a child request (NT3, T-048). Not in ``COMMAND_KINDS`` until the
agent's registry knows it (spec T-048 D6): today's agent answers ``unknown_kind``."""
DEPROVISION = "deprovision"
"""Erase one child from a PC (T-084 §3.10, T-094). Signed again at each delivery from ``device_removal``."""
SYSTEM_COMMAND_KINDS = (DEPROVISION,)
"""Kinds only the server creates: never sent by a parent and never stored in the ``command`` table."""
MAX_COMMAND_MINUTES = 240
MAX_ACTOR_DISPLAY = 64
"""Characters (not bytes) of ``actor_display``; the server cuts a longer session name to this (review #123)."""
_MINUTES_REQUIRED = frozenset({"add_minutes"})
_MINUTES_FORBIDDEN = frozenset({"lock", "refresh_policy", "purge", REQUEST_DECIDED, DEPROVISION})
# A parent's command is always for one child (T-084): without it a PC with several profiles cannot tell
# whose screen to lock. `deprovision` names the one child to erase. Device-wide commands (`purge`) and
# the nudge may still leave it out.
_CHILD_REQUIRED = frozenset({"lock", "unlock", "add_minutes", REQUEST_DECIDED, DEPROVISION})
# Which child request a command answers (T-048 D1): an approved `more_time` comes as `add_minutes`.
_REQUEST_ID_ALLOWED = frozenset({"add_minutes", REQUEST_DECIDED})
DECISION_CODE_PATTERN = r"^[a-z_]{1,32}$"
# `[0-9]` instead of `\d`, which also matches digits of other scripts.
_ISO_WITH_OFFSET = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})"
)


def _canonical_uuid(value: str) -> str:
    """Accept only the 36-character form (no braces or bare hex); upper case is folded to lower case."""
    parsed = str(uuid.UUID(value))
    if parsed != value.lower():
        raise ValueError("uuid_not_canonical")
    return parsed


def _iso_with_offset(value: object) -> datetime:
    """Only ISO 8601 text with an offset: a bare number or a local time would be a guess."""
    if not isinstance(value, str) or not _ISO_WITH_OFFSET.fullmatch(value):
        raise ValueError("time_not_iso_8601_with_offset")
    return datetime.fromisoformat(value)  # raises ValueError for month 13 or offset +99:00


_CanonicalUuid = Annotated[str, Field(max_length=36), AfterValidator(_canonical_uuid)]
_CommandTime = Annotated[datetime, BeforeValidator(_iso_with_offset)]


class CommandArgs(BaseModel):
    """Command arguments. Each key may be absent, never ``null``; ``CommandBody`` says which kind takes which.

    ``minutes`` (``add_minutes``, ``unlock``); ``request_id`` (the child request an ``add_minutes`` or a
    ``request_decided`` answers, T-048); ``decision`` and ``reason_code`` (only ``request_decided``).
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    minutes: int | None = Field(default=None, ge=1, le=MAX_COMMAND_MINUTES)
    request_id: _CanonicalUuid | None = None
    decision: Literal["approved", "rejected"] | None = None
    reason_code: Annotated[str, Field(pattern=DECISION_CODE_PATTERN)] | None = None

    @field_validator("minutes", "request_id", "decision", "reason_code", mode="before")
    @classmethod
    def _no_explicit_null(cls, value: object, info: ValidationInfo) -> object:
        if value is None:
            raise ValueError(f"{info.field_name}_null")
        return value


class CommandBody(BaseModel):
    """What the server signs for an urgent command (02 §6.1). ``strict``: "15" or ``true`` is not a number.

    ``kind`` is any short lower-case word, not the list of known names: a well-formed but unknown
    kind must reach the agent's ``unknown_kind`` check. ``child_id`` (the child the command is for) is
    required for the parent's ``lock``, ``unlock`` and ``add_minutes`` (T-084; review #123, item 5) and
    optional for the others. ``actor_display`` (the sending parent's name, NT4) is optional: the server
    leaves it out of system commands.
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    cmd_id: _CanonicalUuid
    device_id: _CanonicalUuid
    child_id: _CanonicalUuid | None = None
    kind: str = Field(pattern=r"^[a-z_]{1,32}$")
    args: CommandArgs
    actor_display: Annotated[str, Field(min_length=1, max_length=MAX_ACTOR_DISPLAY)] | None = None
    issued_at: _CommandTime
    not_after: _CommandTime

    @field_validator("actor_display")
    @classmethod
    def _nonblank_actor(cls, display: str | None) -> str | None:
        if display is not None and not display.strip():
            raise ValueError("display must contain a visible name")
        return display

    @model_validator(mode="after")
    def _args_match_kind(self) -> CommandBody:
        if self.kind in _MINUTES_REQUIRED and self.args.minutes is None:
            raise ValueError("minutes_required")
        if self.kind in _MINUTES_FORBIDDEN and self.args.minutes is not None:
            raise ValueError("minutes_not_allowed")
        if self.kind in _CHILD_REQUIRED and self.child_id is None:
            raise ValueError("child_id_required")
        self._request_args_match_kind()
        return self

    def _request_args_match_kind(self) -> None:
        """T-048: ``request_id`` only where a request is answered; ``decision`` only in ``request_decided``."""
        args = self.args
        if self.kind == REQUEST_DECIDED:
            if args.request_id is None:
                raise ValueError("request_id_required")
            if args.decision is None:
                raise ValueError("decision_required")
            return
        if args.request_id is not None and self.kind not in _REQUEST_ID_ALLOWED:
            raise ValueError("request_id_not_allowed")
        if args.decision is not None or args.reason_code is not None:
            raise ValueError("decision_not_allowed")


class CommandAck(BaseModel):
    """``POST /commands/{cmd_id}/ack``: what the agent did. ``code`` is empty for ``done``."""

    model_config = ConfigDict(extra="forbid")

    result: Literal["done", "rejected"]
    code: str = Field(pattern=r"^[a-z_]{0,32}$")


# ---------- child requests (NT3, T-048) ----------
REQUEST_KINDS = ("more_time", "wrong_block")
REQUEST_REASONS = ("homework", "unfinished", "other")
MAX_REQUEST_MINUTES = 240  # the CHECK of `child_request.minutes`; the agent itself sends at most 120 (T-100)
REQUEST_SUBJECT_MAX = 253
RequestKind = Literal["more_time", "wrong_block"]
RequestReasonCode = Literal["homework", "unfinished", "other"]
RequestStatus = Literal["pending", "approved", "rejected"]
_REQUEST_HOST = re.compile(HOSTNAME_PATTERN, re.ASCII)
# A bare executable name, as the agent's `strict_exe` (T-100): no path, space, stream or other extension.
_REQUEST_EXE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.exe", re.ASCII | re.IGNORECASE)


def is_request_subject(value: str) -> bool:
    """A lower-case host name with at least one dot, or a bare ``name.exe``; never a URL or a sentence (NT2)."""
    if not value.isascii() or not 0 < len(value) <= REQUEST_SUBJECT_MAX:
        return False
    if _REQUEST_EXE.fullmatch(value):
        return True
    return "." in value and _REQUEST_HOST.fullmatch(value) is not None


class ChildRequestUpload(BaseModel):
    """``POST /requests`` body (T-100 ``request_body``). A field that does not apply is left out, never ``null``.

    ``device_id`` is not here: the server takes it from the access token.
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    eid: _CanonicalUuid
    child_id: _CanonicalUuid
    kind: RequestKind
    subject: Annotated[str, Field(max_length=REQUEST_SUBJECT_MAX)] | None = None
    minutes: Annotated[int, Field(ge=1, le=MAX_REQUEST_MINUTES)] | None = None
    reason: RequestReasonCode | None = None

    @field_validator("subject", "minutes", "reason", mode="before")
    @classmethod
    def _no_explicit_null(cls, value: object, info: ValidationInfo) -> object:
        if value is None:
            raise ValueError(f"{info.field_name}_null")
        return value

    @field_validator("subject")
    @classmethod
    def _host_or_exe(cls, value: str | None) -> str | None:
        if value is not None and not is_request_subject(value):
            raise ValueError("subject_not_host_or_exe")
        return value

    @model_validator(mode="after")
    def _fields_match_kind(self) -> ChildRequestUpload:
        if self.kind == "more_time":
            if self.minutes is None or self.reason is None:
                raise ValueError("minutes_and_reason_required")
            if self.subject is not None:
                raise ValueError("subject_not_allowed")
        else:
            if self.subject is None:
                raise ValueError("subject_required")
            if self.minutes is not None or self.reason is not None:
                raise ValueError("minutes_and_reason_not_allowed")
        return self


class ChildRequestReply(BaseModel):
    """The answer to ``POST /requests`` (T-100 ``_Reply``): the stored state; unset fields are left out."""

    model_config = ConfigDict(extra="forbid")

    status: RequestStatus
    minutes: int | None = Field(default=None, ge=1, le=MAX_REQUEST_MINUTES)
    reason_code: Annotated[str, Field(pattern=DECISION_CODE_PATTERN)] | None = None

    def wire(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)
