"""Fixtures for end-to-end API tests: the real app with its real lifespan, on the test database.

Owner: SV-Server · Task: T-011, T-050
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from ogk_server.application.enroll import CONSENT_VERSION, IssueEnrollCode
from ogk_server.application.login import SESSION_TTL
from ogk_server.application.ports import Actor
from ogk_server.auth.sessions import SESSION_COOKIE, new_csrf_secret, new_session_id
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import ParentSession
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.main import create_app
from ogk_server.settings import Settings

if TYPE_CHECKING:
    from conftest import Family, Seed

AGENT_IP = "203.0.113.7"
PUBLIC_ORIGIN = "https://ogk.test"  # the dashboard origin the CSRF checks compare against (T-050)

Call = Callable[..., Awaitable[httpx.Response]]


def _raw_file(path: Path, raw: bytes) -> Path:
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


def _key_file(path: Path) -> Path:
    return _raw_file(path, Ed25519PrivateKey.generate().private_bytes_raw())


@pytest.fixture
def log_level() -> str:
    """``OGK_LOG_LEVEL`` of the test server; a test that checks DEBUG lines parametrizes it."""
    return "INFO"


@pytest.fixture
def settings(tmp_path: Path, db: Database, log_level: str, data_key: bytes) -> Settings:
    """Points at the same SQLite file as the `db` fixture, which already holds the schema."""
    return Settings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'ogk.db'}",
        token_key_file=_key_file(tmp_path / "token.key"),
        token_kid="tok-2026-11",
        policy_key_file=_key_file(tmp_path / "policy.key"),
        policy_kid="srv-2026-11",
        lookup_key_file=_raw_file(tmp_path / "lookup.key", os.urandom(32)),
        data_key_file=_raw_file(tmp_path / "data.key", data_key),
        public_origin=PUBLIC_ORIGIN,
        log_level=log_level,
    )


@pytest.fixture
async def app(settings: Settings, clock: FixedClock) -> AsyncIterator[FastAPI]:
    application = create_app(settings, clock=clock)
    async with application.router.lifespan_context(application):
        yield application


@pytest.fixture
async def base_url(app: FastAPI) -> AsyncIterator[str]:
    """The app on 127.0.0.1 with the production WebSocket limits (spec T-044 D8)."""
    config = uvicorn.Config(
        app, host="127.0.0.1", port=0, log_level="warning", lifespan="off",
        ws_ping_interval=120, ws_ping_timeout=20, ws_max_size=16384,
    )  # fmt: skip
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    while not server.started:  # noqa: ASYNC110 (uvicorn offers no event for "listening")
        await asyncio.sleep(0.01)
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"ws://127.0.0.1:{port}/api/v1/ws/agent"
    server.should_exit = True
    await task


@pytest.fixture
async def family(seed: Seed) -> Family:
    return await seed()


@pytest.fixture
def issue_code(db: Database, clock: FixedClock) -> Callable[[Family], Awaitable[str]]:
    """``await issue_code(family)`` → a fresh pairing code issued by that family's parent."""

    async def _issue(family: Family) -> str:
        use_case = IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)
        parent = Actor.parent(family.parent_id)
        return (await use_case(parent, family.child_id, CONSENT_VERSION, None, child_consent=True)).code

    return _issue


@pytest.fixture
def call(app: FastAPI) -> Call:
    """``await call("POST", path, json=..., peer=..., headers=...)`` from a given client address."""

    async def _call(method: str, path: str, *, peer: str = AGENT_IP, **kwargs: Any) -> httpx.Response:
        transport = httpx.ASGITransport(app=app, client=(peer, 50123))
        async with httpx.AsyncClient(transport=transport, base_url="http://ogk.test") as client:
            return await client.request(method, path, **kwargs)

    return _call


@dataclass(frozen=True)
class ParentLogin:
    """A parent session opened straight in the database (what a successful login leaves behind)."""

    sid: str = field(repr=False)
    csrf: str = field(repr=False)

    def headers(self, *, csrf: str | None = "own", origin: str | None = PUBLIC_ORIGIN) -> dict[str, str]:
        """Cookie + ``Origin`` + ``X-CSRF-Token`` as the dashboard sends them; ``None`` leaves one out."""
        headers = {"Cookie": f"{SESSION_COOKIE}={self.sid}"}
        if origin is not None:
            headers["Origin"] = origin
        if csrf is not None:
            headers["X-CSRF-Token"] = self.csrf if csrf == "own" else csrf
        return headers


OpenSession = Callable[..., Awaitable[ParentLogin]]


@pytest.fixture
def open_session(db: Database, clock: FixedClock) -> OpenSession:
    """``await open_session(parent_id)`` → a logged-in session of that parent (12 h unless ``lifetime``)."""

    async def _open(parent_id: uuid.UUID, lifetime: timedelta = SESSION_TTL) -> ParentLogin:
        sid, id_hash = new_session_id()
        csrf = new_csrf_secret()
        async with db.sessions() as session, session.begin():
            session.add(
                ParentSession(
                    id_hash=id_hash, parent_id=parent_id, expires_at=clock.wall() + lifetime, csrf_secret=csrf
                )
            )
        return ParentLogin(sid, csrf)

    return _open
