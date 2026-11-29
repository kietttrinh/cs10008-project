"""Agent ↔ server contract (docs/02 §6). Owner: SV-Server · Review: SV-Client.

Changing this file → use the ogk-protocol-change skill, label `protocol`.
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ogk_core.domain.events import UsageEvent


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_id: uuid.UUID
    agent_version: str = Field(max_length=32)
    policy_version: int = Field(ge=0)
    state: Literal["IDLE", "ACTIVE", "WARNING", "GRACE", "LOCKED", "SUSPENDED_NO_UI"]
    used_today_sec: int = Field(ge=0, le=86400)
    budget_used: dict[str, int] = {}
    outbox_len: int = Field(ge=0)
    mono_uptime_sec: int = Field(ge=0)
    wall_clock_skew_sec: int
    flags: list[Literal["clock_tamper", "tls_pin_mismatch", "policy_expired", "tray_unavailable"]] = []


class HeartbeatResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")  # the agent tolerates new fields from the server
    server_time: datetime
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
CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # Base32 without I, L, O, U
ENROLL_CODE_LEN = 8  # 40 random bits, shown to the parent as XXXX-XXXX
_CROCKFORD_LOOK_ALIKES = str.maketrans({"O": "0", "I": "1", "L": "1"})
ED25519_PUBKEY_B64 = r"^[A-Za-z0-9+/]{43}=$"  # standard base64 of exactly 32 bytes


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


# TODO(T-011): EnrollResponse, TokenRefreshRequest, TokenPair
# TODO(T-012): Ack, PolicyBody (schema_version), CommandBody
