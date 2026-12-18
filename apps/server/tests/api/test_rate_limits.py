"""Rate-limit buckets of T-050 (04 §5.2): IPv6 per /64, login and parent API buckets, per session.

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import inspect
from typing import TYPE_CHECKING

import httpx
import pytest
from fastapi import APIRouter, FastAPI, Request
from ogk_server.api.limits import (
    limited_before_the_body,
    login_rate_limit,
    parent_ip_rate_limit,
    session_rate_limit,
)
from ogk_server.api.problems import install_problem_handlers
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.rate_limit import TokenBucketLimiter
from pydantic import BaseModel

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from conftest import Family

    Call = Callable[..., Awaitable[httpx.Response]]


def _enroll_body() -> dict[str, str]:
    return {"code": "K7QM-2XPA", "fingerprint_hash": "a" * 64, "agent_pubkey": "A" * 43 + "="}


@pytest.mark.parametrize("path", ["/api/v1/enroll", "/api/v1/token/refresh"])
async def test_ipv6_addresses_of_one_64_share_a_bucket(call: Call, family: Family, path: str) -> None:
    """Every per-IP bucket keys IPv6 by /64: hopping addresses inside it does not reset the limit."""
    limit = 5 if path.endswith("enroll") else 60
    body = _enroll_body() if path.endswith("enroll") else {"refresh_token": "x" * 43}
    for i in range(limit):
        response = await call("POST", path, json=body, peer=f"2001:db8:1:2::{i + 1:x}")
        assert response.status_code != 429
    limited = await call("POST", path, json=body, peer="2001:db8:1:2:ffff::1")
    assert limited.status_code == 429
    other = await call("POST", path, json=body, peer="2001:db8:1:3::1")  # another /64
    assert other.status_code != 429


@pytest.mark.parametrize(
    ("name", "capacity"), [("login_limiter", 10), ("parent_ip_limiter", 300), ("session_limiter", 60)]
)
async def test_startup_builds_the_t050_buckets(app: FastAPI, name: str, capacity: int) -> None:
    limiter: TokenBucketLimiter = getattr(app.state, name)
    assert all(limiter.acquire("k") == 0 for _ in range(capacity))
    assert limiter.acquire("k") > 0


# --- the dependencies, on a small app (the parent routes themselves come with T-020) ---------


class _Body(BaseModel):
    x: int


def _app(clock: FixedClock) -> FastAPI:
    app = FastAPI()
    install_problem_handlers(app)
    app.state.trusted_proxies = frozenset()
    app.state.login_limiter = TokenBucketLimiter(10, 60, clock)
    app.state.parent_ip_limiter = TokenBucketLimiter(300, 60, clock)
    app.state.session_limiter = TokenBucketLimiter(60, 60, clock)
    login = APIRouter(route_class=limited_before_the_body(login_rate_limit))
    parent = APIRouter(route_class=limited_before_the_body(parent_ip_rate_limit))

    @login.post("/login")
    async def do_login(body: _Body) -> dict[str, int]:
        return {"x": body.x}

    @parent.post("/parent")
    async def do_parent(request: Request, body: _Body) -> dict[str, int]:
        await session_rate_limit(request, request.headers["x-session"])
        return {"x": body.x}

    app.include_router(login)
    app.include_router(parent)
    return app


async def _post(app: FastAPI, path: str, peer: str = "198.51.100.4", **kwargs: object) -> httpx.Response:
    transport = httpx.ASGITransport(app=app, client=(peer, 50123))
    async with httpx.AsyncClient(transport=transport, base_url="https://ogk.test") as client:
        return await client.post(path, **kwargs)  # type: ignore[arg-type]


async def test_f5_login_rate_limited_after_10_per_minute(clock: FixedClock) -> None:
    app = _app(clock)
    for _ in range(10):
        assert (await _post(app, "/login", json={"x": 1})).status_code == 200
    limited = await _post(app, "/login", json={"x": 1})
    assert (limited.status_code, limited.json()["code"], limited.headers["Retry-After"]) == (429, "rate_limited", "6")


async def test_f5_unparsable_login_bodies_count_towards_the_limit(clock: FixedClock) -> None:
    app = _app(clock)
    for _ in range(10):
        assert (await _post(app, "/login", content="{not json")).status_code == 422
    assert (await _post(app, "/login", json={"x": 1})).status_code == 429


async def test_f5_authenticated_request_not_blocked_by_ip_bucket(clock: FixedClock) -> None:
    """A child behind the family NAT uses up the per-IP budget; the parent's session still has its own."""
    app = _app(clock)
    app.state.parent_ip_limiter = TokenBucketLimiter(300, 60, clock)
    for _ in range(60):
        await _post(app, "/parent", json={"x": 1}, headers={"x-session": "child-junk"})
    assert (await _post(app, "/parent", json={"x": 1}, headers={"x-session": "child-junk"})).status_code == 429
    assert (await _post(app, "/parent", json={"x": 1}, headers={"x-session": "parent"})).status_code == 200


async def test_parent_api_is_limited_per_ip_before_the_body(clock: FixedClock) -> None:
    app = _app(clock)
    for _ in range(300):
        await _post(app, "/parent", content="{not json")
    limited = await _post(app, "/parent", json={"x": 1}, headers={"x-session": "s"})
    assert limited.status_code == 429


def test_rate_limit_dependencies_run_on_the_event_loop() -> None:
    for dependency in (login_rate_limit, parent_ip_rate_limit, session_rate_limit):
        assert inspect.iscoroutinefunction(dependency)
