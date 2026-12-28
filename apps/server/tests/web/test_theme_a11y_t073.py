"""Owner: SV-UI · Task: T-073 — Web Dashboard Light/Dark solid tonal theme and a11y guards (F6.1)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from ogk_server.auth.presession import LOGIN, LOGIN_CODE, PreSessionCsrf
from ogk_server.infra.rate_limit import TokenBucketLimiter
from ogk_server.main import create_app

WEB_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web"
STATIC_DIR = WEB_DIR / "static"
TEMPLATES_DIR = WEB_DIR / "templates"


class _Clock:
    def monotonic(self) -> float:
        return 1000.0

    def wall(self) -> datetime:
        return datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


def _dev_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    with pytest.MonkeyPatch.context() as env:
        env.setenv("OGK_ENV", "dev")
        app = create_app()
    clock = _Clock()
    monkeypatch.setitem(app.state._state, "presession", PreSessionCsrf(clock, frozenset({LOGIN, LOGIN_CODE})))
    monkeypatch.setitem(app.state._state, "parent_ip_limiter", TokenBucketLimiter(1000, 60, clock))
    monkeypatch.setitem(app.state._state, "trusted_proxies", frozenset())
    return TestClient(app)


def test_f6_1_web_static_serves_logo_fonts_and_theme_js(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _dev_client(monkeypatch)
    logo = client.get("/web/static/ogk.png")
    assert logo.status_code == 200
    assert logo.headers["content-type"] == "image/png"

    sans = client.get("/web/static/fonts/Be_Vietnam_Pro/BeVietnamPro-Regular.ttf")
    assert sans.status_code == 200
    assert sans.headers["content-type"] == "font/ttf"

    mono = client.get("/web/static/fonts/IBM_Plex_Mono/IBMPlexMono-Regular.ttf")
    assert mono.status_code == 200
    assert mono.headers["content-type"] == "font/ttf"

    js = client.get("/web/static/theme_toggle.js")
    assert js.status_code == 200
    assert "ogk:theme-changed" in js.text
    assert 'removeAttribute("hidden")' in js.text

    # Path traversal and disallowed extensions stay 404
    assert client.get("/web/static/../routes.py").status_code == 404


def test_f6_1_dashboard_renders_logo_and_three_way_theme_menu_vi_en(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _dev_client(monkeypatch)
    for path in ("/web/demo/today", "/login"):
        vi = client.get(f"{path}?lang=vi")
        assert vi.status_code == 200
        assert "/web/static/ogk.png" in vi.text
        assert "/web/static/theme_toggle.js" in vi.text
        assert "data-theme-menu" in vi.text
        assert "Sáng" in vi.text and "Tối" in vi.text and "Theo hệ thống" in vi.text

        en = client.get(f"{path}?lang=en")
        assert en.status_code == 200
        assert "Light" in en.text and "Dark" in en.text and "System" in en.text


def test_f6_1_dashboard_css_and_charts_support_light_dark_without_cdn() -> None:
    css = (STATIC_DIR / "dashboard.css").read_text(encoding="utf-8")
    assert ':root[data-theme="dark"]' in css
    assert '"Be Vietnam Pro"' in css
    assert '"IBM Plex Mono"' in css
    assert "box-shadow:" not in css
    qr_match = re.search(r"\.qr-box\s*\{([^}]+)\}", css)
    assert qr_match is not None and "#ffffff" in qr_match.group(1).lower()
    assert not re.search(r"https?://|//cdn\.", css, re.IGNORECASE)

    charts = (STATIC_DIR / "reports_charts.js").read_text(encoding="utf-8")
    assert "getComputedStyle" in charts
    assert "ogk:theme-changed" in charts


def test_f6_1_all_web_templates_have_no_safe_no_cdn_and_no_inline_script() -> None:
    forbidden = re.compile(r"\|\s*safe\b|https?://|//cdn\.|innerHTML\s*=|<script(?![^>]*\bsrc=)", re.IGNORECASE)
    for tpl in sorted(TEMPLATES_DIR.glob("*.html")):
        text = tpl.read_text(encoding="utf-8")
        assert not forbidden.search(text), f"Forbidden pattern in {tpl.name}"
