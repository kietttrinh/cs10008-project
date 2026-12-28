"""Error pages for browsers: the original status with a readable VI/EN page (T-118, F6.2).

Owner: SV-Server · Task: T-118
"""

from __future__ import annotations

import re
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from ogk_server.api.problems import PROBLEM_JSON, RateLimited, ServerBusy
from ogk_server.application.login import NotAuthenticated
from ogk_server.application.ports import NotFound
from ogk_server.auth.sessions import CsrfFailed
from ogk_server.main import create_app
from ogk_server.web import error_pages

BROWSER = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
STATIC = Path(error_pages.__file__).parent / "static"
CRASH_TEXT = "database is locked: /srv/ogk/ogk.db"  # an internal detail that must not leak


@pytest.fixture
def app() -> FastAPI:
    """The real app without its lifespan: an error page needs no database, key or service."""
    app = create_app()
    errors: dict[str, Exception] = {
        "400": HTTPException(400, "bad_thing"),
        "401": NotAuthenticated(),
        "token": HTTPException(401, "invalid_token", headers={"WWW-Authenticate": "Bearer"}),
        "403": CsrfFailed(),
        "404": NotFound(),
        "418": HTTPException(418, "teapot"),
        "429": RateLimited(retry_after=12),
        "500": RuntimeError(CRASH_TEXT),
        "503": ServerBusy(),
    }

    async def raise_(name: str) -> None:
        raise errors[name]

    async def number(value: int) -> None:
        return None

    app.add_api_route("/raise/{name}", raise_, methods=["GET", "POST"])
    app.add_api_route("/api/v1/raise/{name}", raise_)
    app.add_api_route("/number/{value}", number)
    return app


async def _call(
    app: FastAPI, path: str, *, method: str = "GET", accept: str = BROWSER, **headers: str
) -> httpx.Response:
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    names = {name.replace("_", "-"): value for name, value in headers.items()}
    async with httpx.AsyncClient(transport=transport, base_url="http://ogk.test") as client:
        return await client.request(method, path, headers={"Accept": accept, **names})


@pytest.mark.parametrize(
    ("path", "status", "tag", "vi", "en"),
    [
        ("/raise/400", 400, "Bad Request", "Yêu cầu không hợp lệ", "Bad request"),
        ("/raise/401", 401, "Unauthorized", "Cần đăng nhập", "Sign in required"),
        ("/raise/403", 403, "Forbidden", "Không có quyền truy cập", "Access denied"),
        ("/raise/404", 404, "Not Found", "Không tìm thấy trang", "Page not found"),
        ("/khong-co", 404, "Not Found", "Không tìm thấy trang", "Page not found"),
        ("/web/static/none.css", 404, "Not Found", "Không tìm thấy trang", "Page not found"),
        ("/number/abc", 422, "", "Yêu cầu không hợp lệ", "Bad request"),
        ("/raise/418", 418, "", "Đã xảy ra lỗi", "Something went wrong"),
        ("/raise/429", 429, "Too Many Requests", "Thao tác quá nhanh", "Too many requests"),
        ("/raise/500", 500, "Internal Server Error", "Lỗi máy chủ", "Server error"),
        ("/raise/503", 503, "Service Unavailable", "Dịch vụ tạm ngưng", "Service unavailable"),
    ],
)
async def test_f6_2_browser_gets_a_page_with_the_same_status(
    app: FastAPI, path: str, status: int, tag: str, vi: str, en: str
) -> None:
    for lang, title in (("vi", vi), ("en", en)):
        response = await _call(app, path, Accept_Language=lang)
        assert response.status_code == status
        assert response.headers["content-type"] == "text/html; charset=utf-8"
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["content-language"] == lang
        assert "Accept" in response.headers["vary"].split(", ")
        assert f">{status}</span>" in response.text and tag in response.text
        assert f">{title}</h1>" in response.text
        assert "dash.err" not in response.text  # no missing key


async def test_f6_2_wrong_method_is_a_page_and_keeps_allow(app: FastAPI) -> None:
    response = await _call(app, "/number/1", method="POST")
    assert response.status_code == 405 and response.headers["allow"] == "GET"
    assert "Yêu cầu không hợp lệ" in response.text


async def test_f6_2_page_keeps_the_auth_challenge(app: FastAPI) -> None:
    response = await _call(app, "/raise/token")
    assert response.status_code == 401 and response.headers["www-authenticate"] == "Bearer"
    assert "Cần đăng nhập" in response.text


async def test_f6_2_rate_limit_page_says_how_long(app: FastAPI) -> None:
    response = await _call(app, "/raise/429", Accept_Language="en")
    assert response.headers["retry-after"] == "12"
    assert "Please try again in 12 s." in response.text


async def test_f6_2_language_cookie_beats_the_browser(app: FastAPI) -> None:
    response = await _call(app, "/khong-co", Accept_Language="en", Cookie="ogk_lang=vi")
    assert "Không tìm thấy trang" in response.text


@pytest.mark.parametrize("name", ["401", "403", "404", "429", "500"])
async def test_f4_5_api_and_scripts_keep_problem_json(app: FastAPI, name: str) -> None:
    plain = await _call(app, f"/raise/{name}", accept="*/*")
    others = [
        await _call(app, f"/api/v1/raise/{name}"),  # even when it asks for HTML
        await _call(app, f"/raise/{name}", X_Requested_With="fetch"),
        await _call(app, f"/raise/{name}", HX_Request="true"),
    ]
    for response in (plain, *others):
        assert response.status_code == int(name)
        assert response.headers["content-type"] == PROBLEM_JSON
        assert response.content == plain.content


async def test_f4_5_unknown_api_path_stays_json(app: FastAPI) -> None:
    response = await _call(app, "/api/v1/khong-co")
    assert response.status_code == 404 and response.headers["content-type"] == PROBLEM_JSON


async def test_page_shows_no_detail_and_no_url_text(app: FastAPI) -> None:
    crash = await _call(app, "/raise/500")
    assert "locked" not in crash.text and "/srv" not in crash.text
    assert "bad_thing" not in (await _call(app, "/raise/400")).text
    odd = await _call(app, "/<script>alert(1)</script>/call-0900-123?x=Your+account+is+locked")
    assert odd.text == (await _call(app, "/raise/404")).text  # one page, whatever was asked


async def test_page_works_under_the_production_csp(app: FastAPI) -> None:
    """04 §5.7 ``script-src 'self'``: an inline script or handler would silently not run."""
    html = (await _call(app, "/khong-co")).text
    assert all("src=" in tag for tag in re.findall(r"<script[^>]*>", html))
    assert not re.search(r"\son[a-z]+=", html) and "http://" not in html.replace("http://www.w3.org", "")
    assert "/web/static/error_page.js" in html and (STATIC / "error_page.js").is_file()
    assert re.search(r"<button[^>]*data-go-back[^>]*hidden", html)  # useless without the script


async def test_failed_rendering_falls_back_to_json(app: FastAPI, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError(CRASH_TEXT)

    monkeypatch.setattr(error_pages.templates, "TemplateResponse", broken)
    for name in ("404", "500"):
        response = await _call(app, f"/raise/{name}")
        assert response.status_code == int(name) and response.headers["content-type"] == PROBLEM_JSON
        assert "locked" not in response.text
