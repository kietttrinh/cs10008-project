"""POST /api/v1/token/refresh end to end: rotation, reuse (S7), one 401 for every failure (F4.5).

Owner: SV-Server · Task: T-011, T-012
"""

from __future__ import annotations

import base64
import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from fastapi import FastAPI
from ogk_core.protocol.messages import TokenPair
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.ports import DeviceRecord
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device
from sqlalchemy import select
from structlog.testing import capture_logs

if TYPE_CHECKING:
    import httpx
    from conftest import Family

    Call = Callable[..., Awaitable[httpx.Response]]

AGENT_IP = "203.0.113.7"
THIEF_IP = "198.51.100.9"
UNAUTHORIZED = {"type": "about:blank", "title": "Unauthorized", "status": 401, "code": "invalid_refresh"}


async def _paired(call: Call, issue_code: Callable[[Family], Awaitable[str]], family: Family) -> dict[str, Any]:
    """Pair through the real /enroll and return its JSON (device id + first token pair)."""
    body = {
        "code": await issue_code(family),
        "fingerprint_hash": "f" * 64,
        "agent_pubkey": base64.b64encode(b"k" * 32).decode(),
    }
    response = await call("POST", "/api/v1/enroll", json=body)
    assert response.status_code == 201, response.text
    return response.json()


async def _refresh(call: Call, token: str, **kwargs: Any) -> httpx.Response:
    return await call("POST", "/api/v1/token/refresh", json={"refresh_token": token}, **kwargs)


def _assert_401(response: httpx.Response) -> None:
    assert response.status_code == 401, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json() == UNAUTHORIZED


async def _device_status(db: Database, device_id: str) -> str:
    async with db.sessions() as session:
        return (await session.get_one(Device, uuid.UUID(device_id))).status


# --- 200 -------------------------------------------------------------------------------------


async def test_f4_5_refresh_returns_a_new_pair(app: FastAPI, call: Call, issue_code: Any, family: Family) -> None:
    first = await _paired(call, issue_code, family)
    response = await _refresh(call, first["refresh_token"])
    assert response.status_code == 200 and response.headers["content-type"] == "application/json"
    pair = TokenPair.model_validate_json(response.content)  # parsed from the wire, as the agent does
    assert set(response.json()) == {"access_token", "access_expires_in", "refresh_token", "refresh_expires_in"}
    assert pair.refresh_token != first["refresh_token"]
    assert app.state.tokens.verify_access(pair.access_token) == uuid.UUID(first["device_id"])


async def test_f4_5_agent_keeps_refreshing_every_15_minutes(
    call: Call, clock: FixedClock, issue_code: Any, family: Family
) -> None:
    token = (await _paired(call, issue_code, family))["refresh_token"]
    for _ in range(4):
        clock.advance(timedelta(minutes=15))
        response = await _refresh(call, token)
        assert response.status_code == 200
        token = response.json()["refresh_token"]


# --- S7 --------------------------------------------------------------------------------------


async def test_s7_refresh_reuse_over_http(db: Database, call: Call, issue_code: Any, family: Family) -> None:
    """Agent rotates R0 → R1; a thief replays R0 through Caddy: 401, family dead, device revoked, audited."""
    first = await _paired(call, issue_code, family)
    second = (await _refresh(call, first["refresh_token"])).json()
    _assert_401(await _refresh(call, first["refresh_token"], peer="127.0.0.1", headers={"X-Forwarded-For": THIEF_IP}))
    _assert_401(await _refresh(call, second["refresh_token"]))
    assert await _device_status(db, first["device_id"]) == "revoked"
    async with db.sessions() as session:
        reuse = (await session.scalars(select(AuditLog).where(AuditLog.action == "token_reuse_detected"))).one()
    assert reuse.ip == THIEF_IP  # the real client address, not the proxy's


async def test_s7_refresh_reuse_evicts_the_device_from_the_status_cache(
    app: FastAPI, call: Call, issue_code: Any, family: Family
) -> None:
    """T-012: the app's unit of work evicts on commit, so the revoke is not hidden by a cached status."""
    first = await _paired(call, issue_code, family)
    device = DeviceRecord(id=uuid.UUID(first["device_id"]), parent_id=family.parent_id, status="active")
    cache = app.state.device_cache
    cache.put(device, cache.epoch)  # as if the device had just sent a heartbeat
    await _refresh(call, first["refresh_token"])
    _assert_401(await _refresh(call, first["refresh_token"]))
    assert cache.get(device.id) is None


# The revoked device's still-valid access token is refused by current_device: tests/auth/test_deps.py
# (and end to end through POST /heartbeat in tests/api/test_agent_heartbeat.py, T-012).


# --- 401 / 422 -------------------------------------------------------------------------------


async def test_f4_5_refresh_expired_or_unknown_is_401(
    call: Call, clock: FixedClock, issue_code: Any, family: Family
) -> None:
    """Unknown and expired get the very same body as reuse: a thief learns nothing."""
    first = await _paired(call, issue_code, family)
    _assert_401(await _refresh(call, "r" * 43))
    clock.advance(timedelta(days=30))
    _assert_401(await _refresh(call, first["refresh_token"]))


@pytest.mark.parametrize(
    "body",
    [
        {"refresh_token": "r" * 42},
        {"refresh_token": "r" * 43, "device_id": str(uuid.uuid4())},  # the device comes from the token only
        {},
    ],
    ids=["malformed", "unknown field", "missing"],
)
async def test_f4_5_refresh_rejects_bad_input_422(call: Call, body: dict[str, Any]) -> None:
    response = await call("POST", "/api/v1/token/refresh", json=body)
    assert response.status_code == 422 and response.json()["code"] == "invalid_request"
    assert "r" * 42 not in response.text  # the (possibly real) token is never echoed


async def test_f4_5_refresh_rate_limited_after_60_per_minute(call: Call, clock: FixedClock) -> None:
    """Bounds unauthenticated traffic before the database (review PR #50 #4). 60/min/IP leaves room for
    a school lab of ~40 PCs behind one NAT all refreshing at once after a power cut."""
    for _ in range(60):
        _assert_401(await _refresh(call, "r" * 43))
    limited = await _refresh(call, "r" * 43)
    assert limited.status_code == 429 and limited.json()["code"] == "rate_limited"
    assert limited.headers["Retry-After"] == "1"
    _assert_401(await _refresh(call, "r" * 43, peer="198.51.100.9"))  # another client: its own bucket
    clock.advance(timedelta(seconds=1))
    _assert_401(await _refresh(call, "r" * 43))


async def test_f4_5_unparsable_refresh_bodies_count_towards_the_limit(call: Call) -> None:
    for _ in range(60):
        response = await call(
            "POST", "/api/v1/token/refresh", content="{not json", headers={"content-type": "application/json"}
        )
        assert response.status_code == 422
    assert (await _refresh(call, "r" * 43)).status_code == 429


async def test_f4_5_refresh_logs_no_secret(
    call: Call, issue_code: Any, family: Family, caplog: pytest.LogCaptureFixture
) -> None:
    first = await _paired(call, issue_code, family)
    with capture_logs() as events:
        pair = (await _refresh(call, first["refresh_token"])).json()
    logged = repr(events) + caplog.text
    for secret in (first["refresh_token"], pair["refresh_token"], pair["access_token"]):
        assert secret not in logged
