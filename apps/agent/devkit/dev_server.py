"""In-memory FastAPI development server implementing the OGK agent wire contract.

Replaces the not-yet-merged backend during local agent testing. All state lives in memory
(with optional JSON import/export so `devkit/provision.py` can pre-register devices).
Development-only control routes under `/dev/*` require a random admin token printed at start.

Owner: SV-Client · Tasks: T-014, T-045
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import secrets
import uuid
import zlib
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal

import structlog
import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from fastapi import (
    APIRouter,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    WebSocketException,
    status,
)
from fastapi.responses import JSONResponse
from ogk_core.crypto.signing import sign
from ogk_core.domain.events import UsageEvent
from ogk_core.protocol.messages import (
    CONTRACT_VERSION,
    CROCKFORD_ALPHABET,
    DEPROVISION,
    ENROLL_CODE_LEN,
    MAX_PROFILES_PER_DEVICE,
    ChildRequestUpload,
    EnrollRequest,
    EnrollResponse,
    EventBatch,
    EventBatchReceipt,
    Heartbeat,
    HeartbeatResponse,
    SignedEnvelope,
    normalize_enroll_code,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

log = structlog.get_logger()

CommandKind = Literal["lock", "unlock", "add_minutes", "refresh_policy", "purge"]
_ACCESS_EXPIRES_SEC = 900
_REFRESH_EXPIRES_SEC = 30 * 24 * 3600
_COMMAND_TTL = timedelta(minutes=5)
_ENROLL_TTL = timedelta(minutes=10)
_MAX_INFLATED_BATCH = 512 * 1024
_GZIP_WINDOW_BITS = 16 + zlib.MAX_WBITS


class CommandAckIn(BaseModel):
    """Payload sent by the agent to confirm a command."""

    model_config = ConfigDict(extra="forbid")
    result: Literal["done", "rejected"]
    code: str = Field(default="", max_length=64)


class TokenRefreshIn(BaseModel):
    """Refresh request carrying the current rotating refresh token."""

    model_config = ConfigDict(extra="forbid")
    refresh_token: str = Field(min_length=1, max_length=512, repr=False)


class TokenPairOut(BaseModel):
    """Rotated access and refresh tokens returned by `/api/v1/token/refresh`."""

    model_config = ConfigDict(extra="forbid")
    access_token: str = Field(repr=False)
    access_expires_in: int
    refresh_token: str = Field(repr=False)
    refresh_expires_in: int


class DevPolicyIn(BaseModel):
    """Development-only wrapper carrying a policy body to sign and publish."""

    model_config = ConfigDict(extra="forbid")
    body: dict[str, Any]


class DevCommandIn(BaseModel):
    """Development-only request to sign and dispatch an urgent command."""

    model_config = ConfigDict(extra="forbid")
    kind: CommandKind
    minutes: int | None = Field(default=None, ge=1, le=480)
    device_id: uuid.UUID | None = None
    child_id: uuid.UUID | None = None  # default: the device's first child

    @model_validator(mode="after")
    def _check_minutes_rule(self) -> DevCommandIn:
        if self.kind == "add_minutes" and self.minutes is None:
            raise ValueError("minutes is required for add_minutes")
        if self.kind not in ("add_minutes", "unlock") and self.minutes is not None:
            raise ValueError("minutes is only allowed for add_minutes or unlock")
        return self


class AckRecord(BaseModel):
    """Stored command acknowledgement returned by `GET /dev/acks`."""

    model_config = ConfigDict(extra="forbid")
    cmd_id: str
    device_id: str
    result: Literal["done", "rejected"]
    code: str
    acked_at: datetime


class DevProfileCodeIn(BaseModel):
    """Development-only request to issue a single-use profile binding code."""

    model_config = ConfigDict(extra="forbid")
    child_id: uuid.UUID


class DevDeprovisionIn(BaseModel):
    """Development-only request to unbind a child and queue a signed `deprovision`."""

    model_config = ConfigDict(extra="forbid")
    device_id: uuid.UUID | None = None
    child_id: uuid.UUID


class BindProfileIn(BaseModel):
    """Payload for `POST /api/v1/devices/{did}/profiles` carrying a pairing code."""

    model_config = ConfigDict(extra="forbid")
    code: str = Field(max_length=16, repr=False)


@dataclass
class ProfileCodeRecord:
    """In-memory single-use pairing code for adding a child profile to a device.

    Owner: SV-Client · Task: T-084
    """

    child_id: uuid.UUID
    expires_at: datetime
    used_by_device: uuid.UUID | None = None


@dataclass
class DeviceRecord:
    """In-memory credentials and pending commands for one provisioned device.

    Owner: SV-Client · Tasks: T-014, T-045, T-084
    """

    device_id: uuid.UUID
    child_id: uuid.UUID
    child_ids: list[uuid.UUID] = field(default_factory=list)
    revoked: bool = False
    access_tokens: set[str] = field(default_factory=set, repr=False)
    active_refresh_tokens: set[str] = field(default_factory=set, repr=False)
    used_refresh_tokens: set[str] = field(default_factory=set, repr=False)
    pending_commands: dict[uuid.UUID, SignedEnvelope] = field(default_factory=dict)
    removals: dict[uuid.UUID, set[uuid.UUID]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.child_ids:
            self.child_ids = [self.child_id]


class WsHub:
    """Tracks live WebSocket connections keyed by `device_id`.

    Owner: SV-Client · Tasks: T-014, T-045
    """

    def __init__(self) -> None:
        self._conns: dict[uuid.UUID, WebSocket] = {}

    def register(self, device_id: uuid.UUID, ws: WebSocket) -> None:
        self._conns[device_id] = ws

    def unregister(self, device_id: uuid.UUID, ws: WebSocket) -> None:
        if self._conns.get(device_id) is ws:
            self._conns.pop(device_id, None)

    async def push(self, device_id: uuid.UUID, payload: dict[str, Any]) -> bool:
        ws = self._conns.get(device_id)
        if ws is None:
            return False
        try:
            await ws.send_json(payload)
        except (RuntimeError, WebSocketDisconnect):
            self.unregister(device_id, ws)
            return False
        return True


def _new_access_token() -> str:
    """Make an opaque token shaped like the real JWT (three base64url parts joined by dots).

    The agent validates answers with the shared `TokenPair`, which expects that shape.
    """
    return ".".join(secrets.token_urlsafe(n) for n in (12, 24, 32))


def _extract_bearer(header_value: str | None) -> str | None:
    """Return the token after `Bearer `, or None if the header is missing or malformed."""
    if not header_value:
        return None
    scheme, _, value = header_value.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def _matches_any(candidate: str, pool: set[str]) -> str | None:
    """Compare `candidate` against every value in `pool` in constant time."""
    matched: str | None = None
    for item in pool:
        if hmac.compare_digest(candidate, item):
            matched = item
    return matched


@dataclass
class _PairingCode:
    """Track the code status by digest so the plaintext can be returned just once."""

    child_id: uuid.UUID
    expires_at: datetime
    used: bool = False


class DevEnrollCodeIn(BaseModel):
    """Limit the development code issuer to a single child identifier."""

    model_config = ConfigDict(extra="forbid")
    child_id: uuid.UUID


class DevEnrollCodeOut(BaseModel):
    """Show the code once without including it in the model representation."""

    code: str = Field(repr=False)
    expires_at: datetime


def _enroll_problem(status_code: int, code: str) -> JSONResponse:
    """Match the production problem media type and stable result code."""
    return JSONResponse(
        status_code=status_code,
        media_type="application/problem+json",
        content={"type": "about:blank", "status": status_code, "code": code},
        headers={"Cache-Control": "no-store"},
    )


def _code_digest(code: str) -> bytes:
    """Key the local fixture dictionary by hash so a state inspection cannot reveal a code."""
    return hashlib.sha256(code.encode("ascii")).digest()


class DevServerState:
    """Holds all in-memory state for the development server.

    Owner: SV-Client · Tasks: T-014, T-045
    """

    def __init__(
        self,
        *,
        signing_key: Ed25519PrivateKey | None = None,
        kid: str = "dev-srv-1",
        admin_token: str | None = None,
    ) -> None:
        self.signing_key = signing_key or Ed25519PrivateKey.generate()
        self.kid = kid
        self.admin_token = admin_token or secrets.token_urlsafe(32)
        self.devices: dict[uuid.UUID, DeviceRecord] = {}
        self._pairing_codes: dict[bytes, _PairingCode] = {}
        self._paired_fingerprints: dict[str, uuid.UUID] = {}
        self.policy_version: int = 0
        self.current_policy: SignedEnvelope | None = None
        self.policies: dict[uuid.UUID, SignedEnvelope] = {}
        self.policy_versions: dict[uuid.UUID, int] = {}
        self.profile_codes: dict[str, ProfileCodeRecord] = {}
        self.seen_events: dict[uuid.UUID, UsageEvent] = {}
        self.acks: list[AckRecord] = []
        self.child_requests: list[dict[str, Any]] = []
        self.hub = WsHub()

    def issue_enroll_code(self, child_id: uuid.UUID) -> DevEnrollCodeOut:
        """Issue a new ten-minute code for a child in the local demo."""
        while True:
            code = "".join(secrets.choice(CROCKFORD_ALPHABET) for _ in range(ENROLL_CODE_LEN))
            digest = _code_digest(code)
            if digest not in self._pairing_codes:
                break
        expires_at = datetime.now(UTC) + _ENROLL_TTL
        self._pairing_codes[digest] = _PairingCode(child_id, expires_at)
        half = ENROLL_CODE_LEN // 2
        return DevEnrollCodeOut(code=f"{code[:half]}-{code[half:]}", expires_at=expires_at)

    def enroll(self, request: EnrollRequest) -> EnrollResponse | JSONResponse:
        """Claim a code without yielding so concurrent calls cannot both use it."""
        record = self._pairing_codes.get(_code_digest(request.code))
        now = datetime.now(UTC)
        if record is None:
            return _enroll_problem(404, "enroll_code_not_found")
        if record.used:
            return _enroll_problem(409, "enroll_code_used")
        if record.expires_at <= now:
            return _enroll_problem(410, "enroll_code_expired")
        device_id = uuid.uuid4()
        access, refresh = self.register_device(device_id, record.child_id)
        previous = self._paired_fingerprints.get(request.fingerprint_hash)
        if previous is not None:
            self.devices[previous].revoked = True
        self._paired_fingerprints[request.fingerprint_hash] = device_id
        record.used = True
        return EnrollResponse(
            device_id=device_id,
            child_id=record.child_id,
            server_time=now,
            kid=self.kid,
            server_pubkey=base64.b64encode(self.signing_key.public_key().public_bytes_raw()).decode("ascii"),
            access_token=access,
            access_expires_in=_ACCESS_EXPIRES_SEC,
            refresh_token=refresh,
            refresh_expires_in=_REFRESH_EXPIRES_SEC,
        )

    def register_device(
        self,
        device_id: uuid.UUID,
        child_id: uuid.UUID,
        *,
        access_token: str | None = None,
        refresh_token: str | None = None,
    ) -> tuple[str, str]:
        """Register or update a device and return its `(access_token, refresh_token)` pair."""
        issued_access = access_token or _new_access_token()
        issued_refresh = refresh_token or secrets.token_urlsafe(32)
        record = DeviceRecord(
            device_id=device_id,
            child_id=child_id,
            access_tokens={issued_access},
            active_refresh_tokens={issued_refresh},
        )
        self.devices[device_id] = record
        return issued_access, issued_refresh

    def authenticate_access(self, auth_header: str | None) -> DeviceRecord | None:
        """Resolve an active, non-revoked device from an `Authorization: Bearer` header."""
        presented = _extract_bearer(auth_header)
        if presented is None:
            return None
        for device in self.devices.values():
            if not device.revoked and _matches_any(presented, device.access_tokens) is not None:
                return device
        return None

    def verify_admin(self, dev_header: str | None, auth_header: str | None) -> bool:
        """Check the development admin token in constant time."""
        presented = dev_header or _extract_bearer(auth_header)
        if not presented:
            return False
        return hmac.compare_digest(presented, self.admin_token)

    def rotate_refresh(self, presented: str) -> TokenPairOut | None:
        """Rotate a valid refresh token; revoke the device immediately on reuse."""
        for device in self.devices.values():
            if _matches_any(presented, device.used_refresh_tokens) is not None:
                # Reuse of an already-rotated token indicates theft: revoke the device family.
                device.revoked = True
                device.access_tokens.clear()
                device.active_refresh_tokens.clear()
                log.warning("dev_refresh_reused")
                return None
            matched = _matches_any(presented, device.active_refresh_tokens)
            if matched is not None:
                if device.revoked:
                    return None
                device.active_refresh_tokens.remove(matched)
                device.used_refresh_tokens.add(matched)
                new_access = _new_access_token()
                new_refresh = secrets.token_urlsafe(32)
                device.access_tokens.add(new_access)
                device.active_refresh_tokens.add(new_refresh)
                return TokenPairOut(
                    access_token=new_access,
                    access_expires_in=_ACCESS_EXPIRES_SEC,
                    refresh_token=new_refresh,
                    refresh_expires_in=_REFRESH_EXPIRES_SEC,
                )
        return None

    def publish_policy(self, body: dict[str, Any]) -> SignedEnvelope:
        """Sign and publish a policy body whose integer `version` strictly increases per child."""
        raw_version = body.get("version")
        raw_child = body.get("child_id")
        child_uuid = _parse_optional_uuid(raw_child)
        current = self.policy_versions.get(child_uuid, 0) if child_uuid is not None else self.policy_version
        if type(raw_version) is not int or raw_version <= current:
            raise ValueError("policy_version_must_increase")
        envelope = sign(self.signing_key, body, self.kid)
        if child_uuid is not None:
            self.policy_versions[child_uuid] = raw_version
            self.policies[child_uuid] = envelope
        self.policy_version = raw_version
        self.current_policy = envelope
        log.info("dev_policy_published", version=raw_version)
        return envelope

    def issue_profile_code(self, child_id: uuid.UUID) -> tuple[str, datetime]:
        """Generate a single-use Crockford pairing code for `child_id` (valid for 10 minutes)."""
        raw = "".join(secrets.choice(CROCKFORD_ALPHABET) for _ in range(ENROLL_CODE_LEN))
        expires_at = datetime.now(UTC) + timedelta(minutes=10)
        self.profile_codes[raw] = ProfileCodeRecord(child_id=child_id, expires_at=expires_at)
        return f"{raw[:4]}-{raw[4:]}", expires_at

    def bind_profile(self, device: DeviceRecord, raw_code: str) -> tuple[uuid.UUID, bool]:
        """Bind `device` to the code's child. Returns `(child_id, created)` or raises `HTTPException`."""
        try:
            code = normalize_enroll_code(raw_code)
        except ValueError:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="invalid_code") from None
        record = self.profile_codes.get(code)
        if record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown_code")
        if record.used_by_device is not None:
            if record.used_by_device == device.device_id and record.child_id in device.child_ids:
                return record.child_id, False
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="enroll_code_used")
        if datetime.now(UTC) >= record.expires_at:
            raise HTTPException(status_code=status.HTTP_410_GONE, detail="enroll_code_expired")
        if record.child_id in device.child_ids:
            record.used_by_device = device.device_id
            device.removals.pop(record.child_id, None)
            return record.child_id, False
        if len(device.child_ids) >= MAX_PROFILES_PER_DEVICE:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="profile_limit")
        record.used_by_device = device.device_id
        device.child_ids.append(record.child_id)
        device.removals.pop(record.child_id, None)
        return record.child_id, True

    def queue_deprovision(self, device_id: uuid.UUID, child_id: uuid.UUID) -> DeviceRecord:
        """Unbind `child_id` from `device_id` and queue a `deprovision` signed at delivery."""
        device = self.resolve_device(device_id)
        device.child_ids = [cid for cid in device.child_ids if cid != child_id]
        device.removals.setdefault(child_id, set())
        return device

    def mint_deprovisions(self, device: DeviceRecord) -> list[SignedEnvelope]:
        """Sign a fresh `deprovision` envelope (fresh `cmd_id`, 5 min TTL) for every open removal."""
        now = datetime.now(UTC)
        envelopes: list[SignedEnvelope] = []
        for child_id, cmd_ids in device.removals.items():
            cmd_id = uuid.uuid4()
            body: dict[str, Any] = {
                "cmd_id": str(cmd_id),
                "device_id": str(device.device_id),
                "child_id": str(child_id),
                "kind": DEPROVISION,
                "args": {},
                "issued_at": now.isoformat(),
                "not_after": (now + _COMMAND_TTL).isoformat(),
            }
            envelopes.append(sign(self.signing_key, body, self.kid))
            cmd_ids.add(cmd_id)
        return envelopes

    def ack_deprovision(self, device: DeviceRecord, cmd_id: uuid.UUID, result: str) -> None:
        """Close a pending removal on `done`, and revoke the device once idle and all removals are done."""
        for child_id, cmd_ids in list(device.removals.items()):
            if cmd_id in cmd_ids:
                if result == "done":
                    device.removals.pop(child_id, None)
                    if not device.child_ids and not device.removals:
                        device.revoked = True
                return

    def resolve_device(self, device_id: uuid.UUID | None) -> DeviceRecord:
        """Find the target device for a dev command (defaults to the only device in use when omitted)."""
        if device_id is not None:
            record = self.devices.get(device_id)
            if record is None:
                raise LookupError("device_not_found")
            return record
        live = [device for device in self.devices.values() if not device.revoked]  # pairing again revokes the old one
        if len(live) == 1:
            return live[0]
        raise ValueError("device_id_required")

    def issue_command(
        self,
        device_id: uuid.UUID,
        kind: CommandKind,
        minutes: int | None = None,
        child_id: uuid.UUID | None = None,
    ) -> SignedEnvelope:
        """Sign a command envelope with a 5-minute TTL and queue it for the device."""
        device = self.resolve_device(device_id)
        if child_id is not None and child_id != device.child_id and child_id not in device.child_ids:
            raise LookupError("child_not_bound")
        now = datetime.now(UTC)
        cmd_id = uuid.uuid4()
        args = {"minutes": minutes} if minutes is not None and kind in ("add_minutes", "unlock") else {}
        body: dict[str, Any] = {
            "cmd_id": str(cmd_id),
            "device_id": str(device.device_id),
            "child_id": str(child_id or device.child_id),  # required for lock/unlock/add_minutes (review #123)
            "kind": kind,
            "args": args,
            "issued_at": now.isoformat(),
            "not_after": (now + _COMMAND_TTL).isoformat(),
        }
        envelope = sign(self.signing_key, body, self.kid)
        device.pending_commands[cmd_id] = envelope
        log.info("dev_command_issued", kind=kind)
        return envelope

    def save_to_file(self, path: Path) -> None:
        """Persist signing key and registered devices to JSON for `provision.py`."""
        raw_key = self.signing_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        payload = {
            "kid": self.kid,
            "signing_key_b64": base64.b64encode(raw_key).decode("ascii"),
            "devices": [
                {
                    "device_id": str(dev.device_id),
                    "child_id": str(dev.child_id),
                    "revoked": dev.revoked,
                    "access_tokens": sorted(dev.access_tokens),
                    "active_refresh_tokens": sorted(dev.active_refresh_tokens),
                    "used_refresh_tokens": sorted(dev.used_refresh_tokens),
                }
                for dev in self.devices.values()
            ],
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load_from_file(cls, path: Path) -> DevServerState:
        """Load signing key and registered devices written by `provision.py`."""
        data = json.loads(path.read_text(encoding="utf-8"))
        raw_key = base64.b64decode(data["signing_key_b64"], validate=True)
        state = cls(signing_key=Ed25519PrivateKey.from_private_bytes(raw_key), kid=data["kid"])
        for entry in data.get("devices", []):
            dev_id = uuid.UUID(entry["device_id"])
            state.devices[dev_id] = DeviceRecord(
                device_id=dev_id,
                child_id=uuid.UUID(entry["child_id"]),
                revoked=bool(entry.get("revoked", False)),
                access_tokens=set(entry.get("access_tokens", [])),
                active_refresh_tokens=set(entry.get("active_refresh_tokens", [])),
                used_refresh_tokens=set(entry.get("used_refresh_tokens", [])),
            )
        return state


def _problem(code_status: int, code: str) -> JSONResponse:
    """An RFC 7807 answer like the real server's: the agent tells a refusal from a missing route by this type."""
    return JSONResponse(
        {"status": code_status, "code": code}, status_code=code_status, media_type="application/problem+json"
    )


def _require_device(state: DevServerState, auth_header: str | None) -> DeviceRecord:
    device = state.authenticate_access(auth_header)
    if device is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthorized")
    return device


def _require_admin(state: DevServerState, dev_header: str | None, auth_header: str | None) -> None:
    if not state.verify_admin(dev_header, auth_header):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="admin_token_required")


def _etag_matches(if_none_match: str | None, etag: str) -> bool:
    """Return True if the client's `If-None-Match` header matches `etag`."""
    if not if_none_match:
        return False
    tags = [part.strip().removeprefix("W/") for part in if_none_match.split(",")]
    return etag in tags or "*" in tags


def _parse_optional_uuid(value: object) -> uuid.UUID | None:
    if not isinstance(value, str):
        return None
    try:
        return uuid.UUID(value)
    except ValueError:
        return None


def _child_policy_version(state: DevServerState, child_id: uuid.UUID) -> int:
    if child_id in state.policy_versions:
        return state.policy_versions[child_id]
    return state.policy_version if not state.policy_versions else 0


def _active_latest_version(state: DevServerState, device: DeviceRecord, body: Heartbeat) -> int:
    if body.active_child_id is not None:
        return _child_policy_version(state, body.active_child_id) if body.active_child_id in device.child_ids else 0
    if "active_child_id" in body.model_fields_set:
        return 0
    if len(device.child_ids) == 1:
        return _child_policy_version(state, device.child_ids[0])
    return 0


def _resolve_policy_child(device: DeviceRecord, child_id: uuid.UUID | None) -> uuid.UUID:
    if child_id is not None:
        if child_id not in device.child_ids:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no_policy")
        return child_id
    if len(device.child_ids) > 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="child_id_required")
    if not device.child_ids:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no_policy")
    return device.child_ids[0]


def _register_sync_routes(router: APIRouter, state: DevServerState) -> None:
    """Register heartbeat and policy ETag routes on `/api/v1`."""

    @router.post("/heartbeat", response_model=HeartbeatResponse)
    async def heartbeat(
        body: Heartbeat,
        authorization: Annotated[str | None, Header()] = None,
        x_ogk_agent: Annotated[str | None, Header(alias="X-OGK-Agent")] = None,
    ) -> HeartbeatResponse:
        del x_ogk_agent
        device = _require_device(state, authorization)
        if body.device_id != device.device_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="device_mismatch")
        deprovisions = state.mint_deprovisions(device)
        pending = [env.model_dump(mode="json") for env in (*deprovisions, *device.pending_commands.values())]
        versions = {cid: _child_policy_version(state, cid) for cid in device.child_ids}
        include_map = body.policy_versions is not None or not device.child_ids
        return HeartbeatResponse(
            server_time=datetime.now(UTC),
            latest_policy_version=_active_latest_version(state, device, body),
            pending_commands=pending,
            next_heartbeat_sec=55,
            latest_policy_versions=versions if include_map else None,
            contract=CONTRACT_VERSION,
        )

    @router.get("/policy")
    async def get_policy(
        authorization: Annotated[str | None, Header()] = None,
        if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
        child_id: Annotated[uuid.UUID | None, Query()] = None,
    ) -> Response:
        device = _require_device(state, authorization)
        target = _resolve_policy_child(device, child_id)
        policy = state.policies.get(target) or (state.current_policy if not state.policies else None)
        version = _child_policy_version(state, target)
        if policy is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no_policy")
        etag = f'"{target}:v{version}"' if (child_id is not None or len(device.child_ids) > 1) else f'"v{version}"'
        if _etag_matches(if_none_match, etag):
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})
        return JSONResponse(content=policy.model_dump(mode="json"), headers={"ETag": etag})


async def _inflate_event_body(request: Request) -> bytes:
    inflated = bytearray()
    decoder = zlib.decompressobj(_GZIP_WINDOW_BITS)
    try:
        async for chunk in request.stream():
            while chunk:
                if decoder.eof:
                    decoder = zlib.decompressobj(_GZIP_WINDOW_BITS)
                # Read one byte past the remaining allowance so an oversized body is detected at once.
                inflated.extend(decoder.decompress(chunk, _MAX_INFLATED_BATCH + 1 - len(inflated)))
                if len(inflated) > _MAX_INFLATED_BATCH:
                    raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="event_batch_too_large")
                chunk = decoder.unused_data
    except zlib.error:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="invalid_gzip") from None
    if not decoder.eof:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="invalid_gzip")
    return bytes(inflated)


async def _read_event_batch(request: Request) -> EventBatch:
    encodings = request.headers.getlist("Content-Encoding")
    if not encodings:
        body = await request.body()
    elif len(encodings) == 1 and encodings[0].lower() == "gzip":
        body = await _inflate_event_body(request)
    else:
        raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail="event_batch_encoding")
    try:
        return EventBatch.model_validate_json(body)
    except ValidationError:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="invalid_event_batch") from None


def _register_event_route(router: APIRouter, state: DevServerState) -> None:
    """Register the event batch ingestion route."""

    @router.post("/events:batch")
    async def ingest_events(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> EventBatchReceipt:
        device = _require_device(state, authorization)
        batch = await _read_event_batch(request)
        accepted: list[uuid.UUID] = []
        duplicate: list[uuid.UUID] = []
        rejected: list[uuid.UUID] = []
        for event in batch.events:
            if event.device_id != device.device_id:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="event_owner_mismatch")
            if event.child_id not in device.child_ids:
                rejected.append(event.eid)
                continue
            if event.eid in state.seen_events:
                duplicate.append(event.eid)
            else:
                state.seen_events[event.eid] = event
                accepted.append(event.eid)
        return EventBatchReceipt(accepted=accepted, duplicate=duplicate, rejected=rejected)


def _register_ack_route(router: APIRouter, state: DevServerState) -> None:
    """Register the command acknowledgement route."""

    @router.post("/commands/{cmd_id}/ack", status_code=status.HTTP_204_NO_CONTENT)
    async def ack_command(
        cmd_id: uuid.UUID,
        body: CommandAckIn,
        authorization: Annotated[str | None, Header()] = None,
    ) -> Response:
        device = _require_device(state, authorization)
        device.pending_commands.pop(cmd_id, None)
        state.ack_deprovision(device, cmd_id, body.result)
        state.acks.append(
            AckRecord(
                cmd_id=str(cmd_id),
                device_id=str(device.device_id),
                result=body.result,
                code=body.code,
                acked_at=datetime.now(UTC),
            )
        )
        log.info("dev_command_acked", result=body.result)
        return Response(status_code=status.HTTP_204_NO_CONTENT)


def _register_request_auth_ws_routes(router: APIRouter, state: DevServerState) -> None:
    """Register child requests, refresh token rotation, and agent WebSocket routes."""

    @router.post("/requests")
    async def create_request(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        device = _require_device(state, authorization)
        try:
            body = ChildRequestUpload.model_validate_json(await request.body())
        except ValidationError:
            return _problem(status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid_request")
        if uuid.UUID(body.child_id) not in device.child_ids:
            return _problem(status.HTTP_404_NOT_FOUND, "child_not_bound")
        sent = {"device_id": str(device.device_id), **body.model_dump(exclude_none=True)}
        known = next((item for item in state.child_requests if item["eid"] == body.eid), None)
        if known is not None and known != sent:
            # Another device or another payload must not learn that this id exists (the real server's rule).
            return _problem(status.HTTP_409_CONFLICT, "eid_conflict")
        if known is not None:
            return JSONResponse({"status": "pending"}, status_code=status.HTTP_200_OK)  # a retry: the stored state
        state.child_requests.append(sent)
        return JSONResponse({"status": "pending"}, status_code=status.HTTP_201_CREATED)

    @router.post("/token/refresh", response_model=TokenPairOut)
    async def refresh_token(body: TokenRefreshIn) -> TokenPairOut:
        rotated = state.rotate_refresh(body.refresh_token)
        if rotated is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_refresh_token")
        return rotated

    @router.websocket("/ws/agent")
    async def ws_agent(ws: WebSocket) -> None:
        device = state.authenticate_access(ws.headers.get("authorization"))
        if device is None:
            raise WebSocketException(code=status.WS_1008_POLICY_VIOLATION)
        await ws.accept()
        state.hub.register(device.device_id, ws)
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            state.hub.unregister(device.device_id, ws)


def _register_enroll_route(router: APIRouter, state: DevServerState) -> None:
    """Read the shared request without FastAPI echoing invalid input in validation errors."""

    @router.post("/enroll", response_model=EnrollResponse, status_code=201)
    async def enroll_device(request: Request, response: Response) -> EnrollResponse | JSONResponse:
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw) + len(chunk) > 2048:
                return _enroll_problem(422, "invalid_request")
            raw.extend(chunk)
        try:
            body = EnrollRequest.model_validate_json(raw)
        except ValidationError:
            return _enroll_problem(422, "invalid_request")
        response.headers["Cache-Control"] = "no-store"
        return state.enroll(body)


def _register_code_route(router: APIRouter, state: DevServerState) -> None:
    """Require the existing development admin credential to issue a code."""

    @router.post("/enroll-codes", response_model=DevEnrollCodeOut, status_code=201)
    async def issue_code(
        body: DevEnrollCodeIn,
        response: Response,
        x_dev_token: Annotated[str | None, Header(alias="X-Dev-Token")] = None,
    ) -> DevEnrollCodeOut:
        _require_admin(state, x_dev_token, None)
        response.headers["Cache-Control"] = "no-store"
        return state.issue_enroll_code(body.child_id)


# The same problem codes as `/enroll`, so the agent reads one vocabulary.
_PROFILE_PROBLEMS = {"invalid_code": "invalid_request", "unknown_code": "enroll_code_not_found"}


def _register_profile_routes(router: APIRouter, state: DevServerState) -> None:
    """Register multi-profile binding route on `/api/v1` (kept separate from `/enroll`).

    Owner: SV-Client · Task: T-084
    """

    @router.post("/devices/{did}/profiles")
    async def bind_device_profile(
        did: uuid.UUID,
        body: BindProfileIn,
        authorization: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        device = _require_device(state, authorization)
        if did != device.device_id:
            return _problem(status.HTTP_404_NOT_FOUND, "device_not_found")
        try:
            child_id, created = state.bind_profile(device, body.code)
        except HTTPException as refused:
            detail = str(refused.detail)
            return _problem(refused.status_code, _PROFILE_PROBLEMS.get(detail, detail))
        code_status = status.HTTP_201_CREATED if created else status.HTTP_200_OK
        return JSONResponse({"child_id": str(child_id)}, status_code=code_status)


def _build_agent_router(state: DevServerState) -> APIRouter:
    """Build `/api/v1` routes matching the shared agent-server wire contract."""
    router = APIRouter(prefix="/api/v1")
    _register_enroll_route(router, state)
    _register_sync_routes(router, state)
    _register_event_route(router, state)
    _register_ack_route(router, state)
    _register_request_auth_ws_routes(router, state)
    _register_profile_routes(router, state)
    return router


def _register_dev_write_routes(router: APIRouter, state: DevServerState) -> None:
    """Register `/dev/policy` and `/dev/commands` control routes."""

    @router.post("/policy", response_model=SignedEnvelope)
    async def dev_publish_policy(
        payload: DevPolicyIn,
        x_dev_token: Annotated[str | None, Header(alias="X-Dev-Token")] = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> SignedEnvelope:
        _require_admin(state, x_dev_token, authorization)
        try:
            return state.publish_policy(payload.body)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    @router.post("/commands", response_model=SignedEnvelope)
    async def dev_send_command(
        payload: DevCommandIn,
        x_dev_token: Annotated[str | None, Header(alias="X-Dev-Token")] = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> SignedEnvelope:
        _require_admin(state, x_dev_token, authorization)
        try:
            device = state.resolve_device(payload.device_id)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        try:
            envelope = state.issue_command(device.device_id, payload.kind, payload.minutes, payload.child_id)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        await state.hub.push(device.device_id, envelope.model_dump(mode="json"))
        return envelope


def _register_dev_read_routes(router: APIRouter, state: DevServerState) -> None:
    """Register `/dev/events/count` and `/dev/acks` inspection routes."""

    @router.get("/events/count")
    async def dev_events_count(
        x_dev_token: Annotated[str | None, Header(alias="X-Dev-Token")] = None,
        authorization: Annotated[str | None, Header()] = None,
        subject_suffix: Annotated[str | None, Query(min_length=1, max_length=253)] = None,
    ) -> dict[str, Any]:
        """Count uploaded events, optionally only those whose subject is `subject_suffix` or a name under it.

        Why the filter: an acceptance row on a real VM uses a reserved name (`news.example`, `notepad.exe`), so
        the background traffic of the machine cannot satisfy or spoil the row.
        """
        _require_admin(state, x_dev_token, authorization)
        events = list(state.seen_events.values())
        if subject_suffix is not None:
            wanted = subject_suffix.lower()
            # Match whole labels: `dailynews.example` must not count for the suffix `news.example`.
            events = [
                e for e in events if (subject := str(e.subject).lower()) == wanted or subject.endswith("." + wanted)
            ]
        by_type = Counter(str(event.type) for event in events)
        return {"count": len(events), "by_type": dict(by_type)}

    @router.get("/acks")
    async def dev_acks(
        x_dev_token: Annotated[str | None, Header(alias="X-Dev-Token")] = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, list[dict[str, Any]]]:
        _require_admin(state, x_dev_token, authorization)
        return {"acks": [ack.model_dump(mode="json") for ack in state.acks]}


def _register_dev_profile_routes(router: APIRouter, state: DevServerState) -> None:
    """Register `/dev/profile-codes` and `/dev/deprovision` helpers for multi-profile testing.

    Owner: SV-Client · Task: T-084
    """

    @router.post("/profile-codes", status_code=status.HTTP_201_CREATED)
    async def dev_issue_profile_code(
        payload: DevProfileCodeIn,
        x_dev_token: Annotated[str | None, Header(alias="X-Dev-Token")] = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, str]:
        _require_admin(state, x_dev_token, authorization)
        code, expires_at = state.issue_profile_code(payload.child_id)
        return {"code": code, "child_id": str(payload.child_id), "expires_at": expires_at.isoformat()}

    @router.post("/deprovision")
    async def dev_deprovision_child(
        payload: DevDeprovisionIn,
        x_dev_token: Annotated[str | None, Header(alias="X-Dev-Token")] = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, str]:
        _require_admin(state, x_dev_token, authorization)
        try:
            device = state.resolve_device(payload.device_id)
        except LookupError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        state.queue_deprovision(device.device_id, payload.child_id)
        return {"device_id": str(device.device_id), "child_id": str(payload.child_id)}


def _build_dev_router(state: DevServerState) -> APIRouter:
    """Build development-only control routes protected by the random admin token."""
    router = APIRouter(prefix="/dev")
    _register_code_route(router, state)
    _register_dev_write_routes(router, state)
    _register_dev_read_routes(router, state)
    _register_dev_profile_routes(router, state)
    return router


def create_app(state: DevServerState) -> FastAPI:
    """Create a FastAPI application bound to `state`.

    Owner: SV-Client · Tasks: T-014, T-045
    """
    app = FastAPI(title="OGK Dev Server", docs_url=None, redoc_url=None)
    app.include_router(_build_agent_router(state))
    app.include_router(_build_dev_router(state))
    return app


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for `dev_server`."""
    parser = argparse.ArgumentParser(description="Run the OGK HTTPS development stand-in server.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8443, help="HTTPS port (default: 8443).")
    parser.add_argument("--cert", required=True, type=Path, help="Path to server.pem from make_dev_ca.py.")
    parser.add_argument("--key", required=True, type=Path, help="Path to server.key from make_dev_ca.py.")
    parser.add_argument("--state", type=Path, default=None, help="Optional dev server state JSON from provision.py.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point: load state, print the admin token, and serve over HTTPS."""
    args = build_parser().parse_args(argv)
    state = DevServerState.load_from_file(args.state) if args.state and args.state.exists() else DevServerState()
    print(f"DEV admin token (send in X-Dev-Token header): {state.admin_token}", flush=True)
    app = create_app(state)
    uvicorn.run(app, host=args.host, port=args.port, ssl_certfile=str(args.cert), ssl_keyfile=str(args.key))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
