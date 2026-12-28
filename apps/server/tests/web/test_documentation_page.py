"""Owner: SV-UI — Tests for the public /documentation page and relative /download/OGK.zip link (F6.1, F6.2)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from ogk_server.auth.presession import LOGIN, LOGIN_CODE, PreSessionCsrf
from ogk_server.infra.rate_limit import TokenBucketLimiter
from ogk_server.main import create_app


class _Clock:
    def monotonic(self) -> float:
        return 1000.0

    def wall(self) -> datetime:
        return datetime(2026, 12, 28, 12, 0, tzinfo=UTC)


def _client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    with pytest.MonkeyPatch.context() as env:
        env.setenv("OGK_ENV", "dev")
        app = create_app()
    clock = _Clock()
    monkeypatch.setitem(app.state._state, "presession", PreSessionCsrf(clock, frozenset({LOGIN, LOGIN_CODE})))
    monkeypatch.setitem(app.state._state, "parent_ip_limiter", TokenBucketLimiter(1000, 60, clock))
    monkeypatch.setitem(app.state._state, "trusted_proxies", frozenset())
    return TestClient(app)


def test_documentation_page_renders_relative_download_link_vi_en(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch)

    vi = client.get("/documentation?lang=vi")
    assert vi.status_code == 200
    assert 'href="/download/OGK.zip"' in vi.text
    assert 'data-checksum-url="/download/OGK.zip.sha256"' in vi.text
    assert "data-checksum-dialog" in vi.text
    assert 'target="_blank"' not in vi.text
    assert "duckdns.org" not in vi.text
    for anchor in ("#intro", "#guide", "#guide-parent", "#guide-tray", "#download"):
        assert f'href="{anchor}"' in vi.text
    for section_id in (
        "parent-account",
        "parent-today",
        "parent-profiles",
        "parent-schedule",
        "parent-rules",
        "tray-install",
        "tray-popup",
        "tray-today",
        "tray-rules",
        "tray-changes",
        "tray-blocked",
        "tray-grace",
        "tray-request",
        "tray-lock",
    ):
        assert f'id="{section_id}"' in vi.text
    assert "/web/static/docs_checksum.js" in vi.text
    assert "Hướng dẫn sử dụng" in vi.text

    en = client.get("/documentation?lang=en")
    assert en.status_code == 200
    assert en.cookies.get("ogk_lang") == "en"
    assert 'href="/download/OGK.zip"' in en.text
    assert 'data-checksum-url="/download/OGK.zip.sha256"' in en.text
    assert "Documentation &amp; Download" in en.text or "Documentation & Download" in en.text
    assert "User guide" in en.text


def test_login_and_demo_nav_link_to_documentation(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch)
    for path in ("/login", "/web/demo/today"):
        resp = client.get(f"{path}?lang=en")
        assert resp.status_code == 200
        assert 'href="/documentation"' in resp.text
