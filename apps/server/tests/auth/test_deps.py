"""current_device: Bearer access token → an existing, active device; everything else is 401.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI
from ogk_server.auth.deps import current_device
from ogk_server.auth.device_tokens import DeviceTokenService
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import Base, Child, Device, Parent
from ogk_server.settings import SigningKey

START = datetime(2026, 11, 29, 9, 15, 2, tzinfo=UTC)


@pytest.fixture
async def db(tmp_path: Path) -> AsyncIterator[Database]:
    database = Database(f"sqlite+aiosqlite:///{tmp_path / 'ogk.db'}")
    async with database.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield database
    await database.dispose()


@pytest.fixture
def tokens() -> DeviceTokenService:
    return DeviceTokenService(SigningKey("tok-2026-11", Ed25519PrivateKey.generate()), FixedClock(START))


async def _device(db: Database, status: str = "active") -> uuid.UUID:
    async with db.sessions() as session, session.begin():
        parent = Parent(email_enc="enc", email_hash="a" * 64, pw_hash="argon2id$x", account_name_enc="enc")
        session.add(parent)
        await session.flush()
        child = Child(parent_id=parent.id, display_name_enc="enc", birth_year=2016)
        session.add(child)
        await session.flush()
        device = Device(child_id=child.id, fingerprint_hash="f" * 64, agent_pubkey=b"k" * 32, status=status)
        session.add(device)
        await session.flush()
        return device.id


async def _get_me(db: Database, tokens: DeviceTokenService, headers: dict[str, str]) -> httpx.Response:
    app = FastAPI()
    app.state.db, app.state.tokens = db, tokens

    @app.get("/me")
    async def me(device: Device = Depends(current_device)) -> str:  # noqa: B008 (FastAPI idiom)
        return str(device.id)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get("/me", headers=headers)


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _assert_401(response: httpx.Response) -> None:
    """Same answer whatever went wrong, with the RFC 6750 challenge."""
    assert response.status_code == 401
    assert response.json() == {"detail": "invalid_token"}
    assert response.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'


async def test_f4_5_active_device_is_let_in(db: Database, tokens: DeviceTokenService) -> None:
    device_id = await _device(db)
    response = await _get_me(db, tokens, _bearer(tokens.issue_access(device_id)))
    assert response.status_code == 200 and response.json() == str(device_id)


async def test_f4_5_access_token_of_revoked_device_rejected(db: Database, tokens: DeviceTokenService) -> None:
    """A re-paired or reuse-detected device stops working at once, not 15 minutes later."""
    device_id = await _device(db, status="revoked")
    _assert_401(await _get_me(db, tokens, _bearer(tokens.issue_access(device_id))))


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


async def test_f4_5_token_from_another_server_key_rejected(db: Database, tokens: DeviceTokenService) -> None:
    device_id = await _device(db)
    other = DeviceTokenService(SigningKey("tok-2026-11", Ed25519PrivateKey.generate()), FixedClock(START))
    _assert_401(await _get_me(db, tokens, _bearer(other.issue_access(device_id))))
