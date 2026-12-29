"""Every HTTP answer of the app carries the browser protections (T-124 part B).

Owner: SV-Server · Task: T-124
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Response
from ogk_server.infra.security_headers import HSTS, SECURITY_HEADERS, SecurityHeaders
from ogk_server.main import create_app
from ogk_server.settings import Settings

DEPLOY_GUIDE = Path(__file__).resolve().parents[4] / "docs" / "guides" / "SERVER_DEPLOY.md"


async def _send(app: FastAPI, method: str, path: str, **kwargs: Any) -> httpx.Response:
    # raise_app_exceptions=False: Starlette re-raises after its 500, as uvicorn expects
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="https://ogk.test") as client:
        return await client.request(method, path, **kwargs)


def _assert_protected(response: httpx.Response) -> None:
    for name, value in {**SECURITY_HEADERS, "Strict-Transport-Security": HSTS}.items():
        assert response.headers.get_list(name) == [value], name  # once, never doubled


@pytest.mark.parametrize(
    ("method", "path", "kwargs", "status"),
    [
        ("GET", "/login", {}, 200),
        ("GET", "/", {"headers": {"Accept": "text/html"}}, 303),
        ("GET", "/web/static/login.js", {}, 200),
        ("GET", "/healthz", {}, 200),
        ("GET", "/readyz", {}, 200),
        ("GET", "/api/v1/auth/session", {}, 401),
        ("GET", "/no-such-page", {}, 404),
        ("GET", "/no-such-page", {"headers": {"Accept": "text/html"}}, 404),
        ("POST", "/api/v1/enroll", {"content": b"x" * 300_000}, 413),
        ("POST", "/api/v1/enroll", {"json": {}}, 422),
    ],
)
async def test_f5_headers_on_every_response(
    app: FastAPI, method: str, path: str, kwargs: dict[str, Any], status: int
) -> None:
    response = await _send(app, method, path, **kwargs)
    assert response.status_code == status
    _assert_protected(response)


@pytest.mark.parametrize("accept", ["application/json", "text/html"])
async def test_f5_headers_on_an_unexpected_error(app: FastAPI, accept: str) -> None:
    async def broken() -> None:
        raise RuntimeError("boom")

    app.add_api_route("/broken", broken)
    response = await _send(app, "GET", "/broken", headers={"Accept": accept})
    assert response.status_code == 500
    _assert_protected(response)


async def test_f5_no_hsts_on_a_plain_http_origin(settings: Settings) -> None:
    app = create_app(settings.model_copy(update={"public_origin": "http://127.0.0.1:8000"}))
    async with app.router.lifespan_context(app):
        response = await _send(app, "GET", "/healthz")
    assert "strict-transport-security" not in response.headers
    assert response.headers["x-frame-options"] == "DENY"


async def test_f5_a_header_set_by_the_route_is_kept(app: FastAPI) -> None:
    async def own() -> Response:
        return Response(headers={"referrer-policy": "same-origin"})

    app.add_api_route("/own", own)
    assert (await _send(app, "GET", "/own")).headers.get_list("referrer-policy") == ["same-origin"]


async def test_f5_websocket_messages_are_untouched() -> None:
    sent: list[Any] = []

    async def inner(_scope: Any, _receive: Any, send: Any) -> None:
        await send({"type": "websocket.accept"})

    async def send(message: Any) -> None:
        sent.append(message)

    await SecurityHeaders(inner, lambda: True)({"type": "websocket"}, None, send)  # type: ignore[arg-type]
    assert sent == [{"type": "websocket.accept"}]


def test_f5_caddy_and_the_app_send_the_same_values() -> None:
    """The Caddyfile of the deploy guide replaces our values: a difference would weaken one of the two."""
    block = re.search(r"\theader \{\n(.*?)\n\t\}", DEPLOY_GUIDE.read_text(encoding="utf-8"), re.S)
    assert block is not None
    caddy = {}
    for line in block.group(1).splitlines():
        name, _, value = line.strip().partition(" ")
        if not name.startswith("-"):
            caddy[name] = value.strip('"')
    ours = {**SECURITY_HEADERS, "Strict-Transport-Security": HSTS}
    assert caddy == {name: value for name, value in ours.items() if name != "X-Frame-Options"}
