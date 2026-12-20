"""BodySizeLimit: 413 before the handler, with and without Content-Length (spec T-050 §2).

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Request
from ogk_server.api.problems import problem
from ogk_server.infra.body_limit import BodySizeLimit
from ogk_server.main import create_app
from ogk_server.settings import Settings

LIMIT = 1024


def _app() -> tuple[FastAPI, list[int]]:
    app = FastAPI()
    seen: list[int] = []

    @app.post("/echo")
    async def echo(request: Request) -> dict[str, int]:
        body = await request.body()
        seen.append(len(body))
        return {"size": len(body)}

    @app.get("/hello")
    async def hello() -> dict[str, str]:
        return {"hello": "world"}

    app.add_middleware(BodySizeLimit, max_bytes=lambda: LIMIT, too_large=problem(413, "payload_too_large"))
    return app, seen


async def _client(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://ogk.test")


async def _chunks(total: int, size: int = 100) -> AsyncIterator[bytes]:
    for start in range(0, total, size):
        yield b"x" * min(size, total - start)


def _assert_413(response: httpx.Response) -> None:
    assert response.status_code == 413
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["code"] == "payload_too_large"


async def test_body_at_the_limit_passes() -> None:
    app, seen = _app()
    async with await _client(app) as client:
        assert (await client.post("/echo", content=b"x" * LIMIT)).json() == {"size": LIMIT}
        assert (await client.post("/echo", content=_chunks(LIMIT))).json() == {"size": LIMIT}
    assert seen == [LIMIT, LIMIT]


async def test_body_over_limit_is_413_with_and_without_content_length() -> None:
    app, seen = _app()
    async with await _client(app) as client:
        _assert_413(await client.post("/echo", content=b"x" * (LIMIT + 1)))
        _assert_413(await client.post("/echo", content=_chunks(LIMIT + 1)))  # chunked: no Content-Length
    assert seen == []  # the handler never ran


async def test_declared_length_over_the_limit_is_refused_without_reading_the_body() -> None:
    app, _ = _app()
    reads = 0

    async def receive() -> dict[str, Any]:
        nonlocal reads
        reads += 1
        return {"type": "http.request", "body": b"", "more_body": False}

    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/echo",
        "raw_path": b"/echo",
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"ogk.test"), (b"content-length", b"999999999")],
        "client": ("198.51.100.4", 50123),
        "server": ("ogk.test", 443),
        "state": {},
    }
    await app(scope, receive, send)
    assert sent[0]["status"] == 413
    assert reads == 0


async def test_requests_without_a_body_are_untouched() -> None:
    app, _ = _app()
    async with await _client(app) as client:
        assert (await client.get("/hello")).json() == {"hello": "world"}


@pytest.fixture
def small_settings(settings: Settings) -> Settings:
    return settings.model_copy(update={"max_body_bytes": 2048})


async def test_the_server_applies_ogk_max_body_bytes_on_every_route(small_settings: Settings) -> None:
    app = create_app(small_settings)
    async with app.router.lifespan_context(app), await _client(app) as client:
        _assert_413(await client.post("/api/v1/enroll", content=b"{" + b" " * 4096 + b"}"))
        _assert_413(await client.post("/api/v1/token/refresh", content=_chunks(4096)))
        _assert_413(await client.post("/no/such/route", content=b"x" * 4096))
        assert (await client.post("/api/v1/enroll", json={})).status_code == 422  # small bodies still reach it
