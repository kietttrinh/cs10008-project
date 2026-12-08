"""current_device: Bearer access token → an existing, active device; everything else is 401.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI
from ogk_server.api.problems import PROBLEM_JSON, install_problem_handlers
from ogk_server.application.ports import DeviceRecord
from ogk_server.auth.deps import current_device
from ogk_server.auth.device_tokens import DeviceTokenService
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.settings import SigningKey

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import HoldWriteLock, Seed

START = datetime(2026, 11, 29, 9, 15, 2, tzinfo=UTC)


@pytest.fixture
def tokens() -> DeviceTokenService:
    return DeviceTokenService(SigningKey("tok-2026-11", Ed25519PrivateKey.generate()), FixedClock(START))


async def _get_me(db: Database, tokens: DeviceTokenService, headers: dict[str, str]) -> httpx.Response:
    app = FastAPI()
    install_problem_handlers(app)
    app.state.db, app.state.tokens, app.state.clock = db, tokens, FixedClock(START)

    @app.get("/me")
    async def me(device: DeviceRecord = Depends(current_device)) -> dict[str, str]:  # noqa: B008 (FastAPI idiom)
        return {"device_id": str(device.id), "child_id": str(device.child_id)}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get("/me", headers=headers)


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _assert_401(response: httpx.Response) -> None:
    """Same problem+json whatever went wrong (02 §6), with the RFC 6750 challenge."""
    assert response.status_code == 401
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json() == {"type": "about:blank", "title": "Unauthorized", "status": 401, "code": "invalid_token"}
    assert response.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'


async def test_f4_5_active_device_is_let_in(db: Database, seed: Seed, tokens: DeviceTokenService) -> None:
    family = await seed()
    response = await _get_me(db, tokens, _bearer(tokens.issue_access(family.device_id)))
    assert response.status_code == 200
    assert response.json() == {"device_id": str(family.device_id), "child_id": str(family.child_id)}


async def test_f4_5_access_token_of_revoked_device_rejected(
    db: Database, seed: Seed, tokens: DeviceTokenService
) -> None:
    """A re-paired or reuse-detected device stops working at once, not 15 minutes later."""
    family = await seed(device_status="revoked")
    _assert_401(await _get_me(db, tokens, _bearer(tokens.issue_access(family.device_id))))


async def test_f4_5_access_token_of_unknown_device_rejected(db: Database, tokens: DeviceTokenService) -> None:
    """e.g. the device row was deleted with the child's data: a still-valid JWT must not help."""
    _assert_401(await _get_me(db, tokens, _bearer(tokens.issue_access(uuid.uuid4()))))


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": ""},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer not.a.jwt"},
        {"Authorization": "Basic dXNlcjpwYXNz"},
    ],
    ids=["missing", "empty", "no token", "garbage", "basic auth"],
)
async def test_f4_5_requests_without_a_valid_bearer_token_rejected(
    db: Database, tokens: DeviceTokenService, headers: dict[str, str]
) -> None:
    _assert_401(await _get_me(db, tokens, headers))


async def test_f4_5_token_from_another_server_key_rejected(
    db: Database, seed: Seed, tokens: DeviceTokenService
) -> None:
    family = await seed()
    other = DeviceTokenService(SigningKey("tok-2026-11", Ed25519PrivateKey.generate()), FixedClock(START))
    _assert_401(await _get_me(db, tokens, _bearer(other.issue_access(family.device_id))))


async def test_f4_5_authentication_does_not_wait_for_the_write_lock(
    db: Database, seed: Seed, tokens: DeviceTokenService, hold_write_lock: HoldWriteLock
) -> None:
    """Checking the device is a read: it must not queue behind a write (review PR #50 #4)."""
    family = await seed()
    async with hold_write_lock():
        response = await asyncio.wait_for(_get_me(db, tokens, _bearer(tokens.issue_access(family.device_id))), 2.0)
    assert response.status_code == 200
