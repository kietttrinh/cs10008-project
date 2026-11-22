"""Agent ↔ server contract (docs/02 §6). Owner: SV-Server · Review: SV-Client.

Changing this file → use the ogk-protocol-change skill, label `protocol`.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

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


# TODO(T-012): EnrollRequest/Response, TokenRefresh, Ack, PolicyBody (schema_version), CommandBody
