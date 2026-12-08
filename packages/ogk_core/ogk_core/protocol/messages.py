"""Agent ↔ server contract (docs/02 §6). Owner: SV-Server · Review: SV-Client.

Changing this file → use the ogk-protocol-change skill, label `protocol`.
"""

from __future__ import annotations

import base64
import re
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import AwareDatetime, BaseModel, BeforeValidator, ConfigDict, Field, StrictInt, field_validator

from ogk_core.domain.events import UsageEvent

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
MAX_CLOCK_SKEW_SEC = 10 * 366 * 86_400  # ±10 years: anything larger is a broken clock, not a skew
CATEGORY_PATTERN = r"^[a-z][a-z0-9_]{0,31}$"  # same rule as a policy budget's category
AGENT_VERSION_PATTERN = r"^[0-9A-Za-z.+-]{1,32}$"  # e.g. "1.2.3", "0.1.0+dev"; stored on the device row
MAX_BUDGET_ENTRIES = 64  # a policy has at most 64 budgets

Category = Annotated[str, Field(pattern=CATEGORY_PATTERN)]
DaySeconds = Annotated[int, Field(ge=0, le=86_400)]


class Heartbeat(BaseModel):
    """What the agent reports about every minute (02 §6.1). Server input → ``extra="forbid"`` and bounded.

    Only ``policy_version``, ``agent_version`` and ``flags`` are stored (overwritten, PRIVACY.md);
    the other fields are validated, never stored.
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
    wall_clock_skew_sec: int = Field(ge=-MAX_CLOCK_SKEW_SEC, le=MAX_CLOCK_SKEW_SEC)
    flags: list[HeartbeatFlag] = Field(default_factory=list, max_length=16)

    @field_validator("flags")
    @classmethod
    def _flags_are_unique(cls, flags: list[HeartbeatFlag]) -> list[HeartbeatFlag]:
        if len(set(flags)) != len(flags):
            raise ValueError("duplicate_flag")
        return flags


class HeartbeatResponse(BaseModel):
    """The server's answer. Read by the agent → ``extra="ignore"``: an old agent tolerates new fields.

    ``next_heartbeat_sec`` is sent only when the server overrides the agent's own 55 ± 5 s jitter
    (the server serializes with ``exclude_unset``; the agent checks ``model_fields_set``).
    """

    model_config = ConfigDict(extra="ignore")  # the agent tolerates new fields from the server
    server_time: ServerTime
    latest_policy_version: int
    pending_commands: list[dict[str, Any]] = []
    next_heartbeat_sec: int = 55


class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[UsageEvent] = Field(max_length=500)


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


# TODO(T-012): Ack, PolicyBody (schema_version), CommandBody
