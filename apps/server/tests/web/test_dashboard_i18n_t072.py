"""Owner: SV-UI · Task: T-072 — Dashboard VI/EN negotiation, headers, and runtime switching (F6.1, F6.2, F6.7)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from ogk_server.auth.presession import PreSessionCsrf
from ogk_server.main import create_app
from ogk_server.web.i18n import request_locale, safe_next_url, tr_for
from starlette.requests import Request

with pytest.MonkeyPatch.context() as _env:
    _env.setenv("OGK_ENV", "dev")  # the demo routes exist only in dev (T-104)
    app = create_app()

WEB_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web"


class _TestClock:
    def monotonic(self) -> float:
        return 2000.0

    def wall(self) -> datetime:
        return datetime(2026, 12, 21, 12, 0, tzinfo=UTC)


def _make_request(*, accept_language: str | None = None, cookie: str | None = None) -> Request:
    headers: list[tuple[bytes, bytes]] = []
    if accept_language is not None:
        headers.append((b"accept-language", accept_language.encode("latin-1")))
    if cookie is not None:
        headers.append((b"cookie", cookie.encode("latin-1")))
    return Request({"type": "http", "method": "GET", "path": "/login", "headers": headers})


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta\s+name="csrf-token"\s+content="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _vary_tokens(resp_headers: dict[str, str]) -> set[str]:
    return {tok.strip().lower() for tok in resp_headers.get("vary", "").split(",") if tok.strip()}


def test_f6_7_request_locale_priority() -> None:
    req_en_hdr = _make_request(accept_language="en-US,en;q=0.9,vi;q=0.8")
    assert request_locale(req_en_hdr) == "en"

    req_cookie_vi = _make_request(accept_language="en-US,en;q=0.9", cookie="ogk_lang=vi")
    assert request_locale(req_cookie_vi) == "vi"

    # parent.locale wins over ogk_lang cookie and Accept-Language
    assert request_locale(req_cookie_vi, parent_locale="en") == "en"

    # Unsupported language falls back safely to default "vi"
    req_ja = _make_request(accept_language="ja-JP,ja;q=0.9", cookie="ogk_lang=fr")
    assert request_locale(req_ja, parent_locale="de") == "vi"


def test_f6_2_tr_for_caches_translator_per_locale() -> None:
    assert tr_for("vi") is tr_for("vi")
    assert tr_for("en") is tr_for("en")
    assert tr_for("vi") is not tr_for("en")
    assert tr_for("fr") is tr_for("vi")


def test_f6_2_safe_next_url_blocks_open_redirects() -> None:
    assert safe_next_url("/web/demo/schedule?child=c1&lang=vi") == "/web/demo/schedule?child=c1"
    assert safe_next_url("/login?lang=en") == "/login"
    for bad in ("https://evil.example/x", "//evil.example", "/\\evil", "/ok\r\nSet-Cookie: a=1", "relative", ""):
        assert safe_next_url(bad) == "/login"


def test_f6_2_html_responses_include_content_language_and_vary() -> None:
    app.state.presession = PreSessionCsrf(_TestClock())
    client = TestClient(app)
    for path in ("/login", "/web/demo/login", "/web/demo/schedule"):
        resp = client.get(path, headers={"Accept-Language": "en-US,en;q=0.9,vi;q=0.8"})
        assert resp.status_code == 200
        assert resp.headers["content-language"] == "en"
        assert {"accept-language", "cookie"}.issubset(_vary_tokens(dict(resp.headers)))
        assert '<html lang="en">' in resp.text
        assert 'action="/web/prefs/locale"' in resp.text


def test_f6_2_locale_post_requires_csrf_and_validates_locale() -> None:
    client = TestClient(app)
    page = client.get("/web/demo/schedule")
    csrf = _extract_csrf(page.text)

    no_csrf = client.post("/web/prefs/locale", data={"locale": "en", "next": "/web/demo/schedule"})
    assert no_csrf.status_code == 403

    wrong_csrf = client.post(
        "/web/prefs/locale",
        headers={"X-CSRF-Token": "wrong-token"},
        data={"locale": "en", "next": "/web/demo/schedule"},
    )
    assert wrong_csrf.status_code == 403

    bad_locale = client.post(
        "/web/prefs/locale",
        headers={"X-CSRF-Token": csrf},
        data={"locale": "fr", "next": "/web/demo/schedule"},
    )
    assert bad_locale.status_code == 422
    assert "ogk_lang=" not in bad_locale.headers.get("set-cookie", "")


def test_f6_2_locale_post_sets_cookie_and_preserves_query_params() -> None:
    client = TestClient(app)
    page = client.get("/web/demo/schedule?child=c1")
    csrf = _extract_csrf(page.text)

    switched = client.post(
        "/web/prefs/locale",
        headers={"X-CSRF-Token": csrf},
        data={"locale": "en", "next": "/web/demo/schedule?child=c1&lang=vi"},
        follow_redirects=False,
    )
    assert switched.status_code == 303
    assert switched.headers["location"] == "/web/demo/schedule?child=c1"
    assert switched.headers["content-language"] == "en"
    assert "ogk_lang=en" in switched.headers["set-cookie"]

    # Subsequent GET without ?lang= uses ogk_lang=en cookie even if Accept-Language prefers vi
    reloaded = client.get("/web/demo/schedule?child=c1", headers={"Accept-Language": "vi-VN,vi;q=0.9"})
    assert reloaded.status_code == 200
    assert reloaded.headers["content-language"] == "en"
    assert '<html lang="en">' in reloaded.text
    assert "Daily quota &amp; weekly schedule" in reloaded.text

    # Fetch mode returns JSON without redirect
    ajax = client.post(
        "/web/prefs/locale",
        headers={"X-CSRF-Token": csrf, "X-Requested-With": "fetch"},
        data={"locale": "vi", "next": "/web/demo/schedule?child=c1"},
    )
    assert ajax.status_code == 200
    assert ajax.json() == {"locale": "vi"}
    assert "ogk_lang=vi" in ajax.headers["set-cookie"]


def test_f6_2_locale_post_works_with_presession_csrf_and_blocks_open_redirect() -> None:
    app.state.presession = PreSessionCsrf(_TestClock())
    client = TestClient(app, base_url="https://testserver")
    login_page = client.get("/login")
    csrf = _extract_csrf(login_page.text)

    resp = client.post(
        "/web/prefs/locale",
        headers={"X-CSRF-Token": csrf},
        data={"locale": "en", "next": "https://evil.example/phish"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/login"
    assert "ogk_lang=en" in resp.headers["set-cookie"]
    assert "Secure" in resp.headers["set-cookie"]


def test_f6_1_lang_switch_asset_served() -> None:
    client = TestClient(app)
    resp = client.get("/web/static/lang_switch.js")
    assert resp.status_code == 200
    assert "javascript" in resp.headers["content-type"]


def test_f6_1_templates_no_safe_no_cdn_and_all_translated() -> None:
    for path in sorted((WEB_DIR / "templates").glob("*.html")):
        text = path.read_text(encoding="utf-8")
        assert "|safe" not in text and "| safe" not in text, f"Forbidden |safe in {path.name}"
        for bad in ("http://", "https://", "//cdn"):
            assert bad not in text, f"External URL {bad!r} in {path.name}"
    for path in sorted((WEB_DIR / "static").glob("*.js")):
        text = path.read_text(encoding="utf-8")
        for bad in ("http://", "https://", "//cdn"):
            assert bad not in text, f"External URL {bad!r} in {path.name}"

    client = TestClient(app)
    page = client.get("/web/demo/schedule", headers={"Accept-Language": "en"})
    assert 'aria-label="VI — Switch to Vietnamese"' in page.text
    assert 'aria-label="EN — Switch to English"' in page.text


def test_f6_2_locale_cookie_ignores_untrusted_forwarded_proto() -> None:
    app.state.trusted_proxies = frozenset()
    client = TestClient(app)
    page = client.get("/web/demo/schedule")
    csrf = _extract_csrf(page.text)

    resp = client.post(
        "/web/prefs/locale",
        headers={"X-CSRF-Token": csrf, "X-Forwarded-Proto": "https"},
        data={"locale": "en", "next": "/web/demo/schedule"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert "ogk_lang=en" in resp.headers["set-cookie"]
    assert "Secure" not in resp.headers["set-cookie"]
