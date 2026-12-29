"""The real deployment: Caddy → Uvicorn (``--proxy-headers``, on by default) → our ``client_ip``.

Uvicorn's ``ProxyHeadersMiddleware`` rewrites ``request.client`` from ``X-Forwarded-For`` before the
app runs, so two layers read the header with two trust lists (review PR #50). These tests run the
app wrapped in that middleware, as ``docs/05`` starts it, and check the rate-limit key and the
audited IP.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import base64
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from ogk_server.application.enroll import CONSENT_VERSION, IssueEnrollCode
from ogk_server.application.ports import Actor
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.main import create_app
from ogk_server.settings import Settings
from sqlalchemy import select
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

if TYPE_CHECKING:
    from conftest import Family

CADDY = "127.0.0.1"
AGENT = "203.0.113.7"

Post = Any  # async (peer, xff, body=None) -> httpx.Response


@pytest.fixture
async def post(settings: Settings, clock: FixedClock) -> AsyncIterator[Post]:
    """POST /enroll through ``ProxyHeadersMiddleware``, as ``--forwarded-allow-ips 127.0.0.1`` runs it."""
    app = create_app(settings, clock=clock)
    deployed = ProxyHeadersMiddleware(app, trusted_hosts=CADDY)  # type: ignore[arg-type]

    async def _post(peer: str, xff: str | None, body: dict[str, Any] | None = None) -> httpx.Response:
        transport = httpx.ASGITransport(app=deployed, client=(peer, 50123))  # type: ignore[arg-type]
        headers = {"X-Forwarded-For": xff} if xff is not None else {}
        async with httpx.AsyncClient(transport=transport, base_url="http://ogk.test") as client:
            return await client.post("/api/v1/enroll", json=body or _body("K7QM-2XPA"), headers=headers)

    async with app.router.lifespan_context(app):
        yield _post


def _body(code: str) -> dict[str, Any]:
    return {"code": code, "fingerprint_hash": "f" * 64, "agent_pubkey": base64.b64encode(b"k" * 32).decode()}


async def _sixth_is_limited(post: Post, peer: str, xffs: list[str]) -> bool:
    for xff in xffs[:5]:
        assert (await post(peer, xff)).status_code == 404
    return (await post(peer, xffs[5])).status_code == 429


async def test_behind_caddy_each_client_has_its_own_bucket(post: Post) -> None:
    for i in range(6):
        assert (await post(CADDY, f"10.0.0.{i}")).status_code == 404  # 6 different clients, 1 each


async def test_behind_caddy_a_spoofed_left_part_does_not_give_fresh_buckets(post: Post) -> None:
    """The client sends its own XFF; Caddy appends the real address on the right."""
    assert await _sixth_is_limited(post, CADDY, [f"198.51.100.{i}, {AGENT}" for i in range(6)])


async def test_direct_client_cannot_choose_its_address(post: Post) -> None:
    """Not through Caddy: neither layer trusts the header."""
    assert await _sixth_is_limited(post, AGENT, [f"10.0.0.{i}" for i in range(6)])


async def test_garbage_in_xff_does_not_give_fresh_buckets(post: Post) -> None:
    """Uvicorn hands a non-address on as the client ("not-an-ip-3"): all such requests share one bucket."""
    assert await _sixth_is_limited(post, CADDY, [f"{AGENT}, not-an-ip-{i}" for i in range(6)])


async def test_behind_caddy_the_audited_ip_is_the_agents(
    post: Post, db: Database, clock: FixedClock, family: Family
) -> None:
    issued = await IssueEnrollCode(SqlUnitOfWork(db.sessions, clock), clock)(
        Actor.parent(family.parent_id), family.child_id, CONSENT_VERSION, None, child_consent=True
    )
    code = issued.code
    assert (await post(CADDY, f"198.51.100.1, {AGENT}", _body(code))).status_code == 201
    async with db.sessions() as session:
        (consent,) = (await session.scalars(select(AuditLog).where(AuditLog.action == "consent_recorded"))).all()
    assert consent.ip == AGENT
