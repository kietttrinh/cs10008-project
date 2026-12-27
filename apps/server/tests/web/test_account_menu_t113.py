"""Owner: SV-UI · Task: T-113 — Parent Dashboard Account dropdown menu & Settings page layout (F5, F6)."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from ogk_server.application.login import SessionContext
from ogk_server.application.ports import ParentRecord, SessionRecord
from ogk_server.auth.deps import current_parent, current_session
from ogk_server.auth.presession import LOGIN, LOGIN_CODE, PreSessionCsrf
from ogk_server.infra.rate_limit import TokenBucketLimiter
from ogk_server.infra.uow import get_read_uow, get_uow
from ogk_server.main import create_app
from ogk_server.web.pages import Page, dashboard_page
from ogk_server.web.security_page import get_security_vm
from ogk_server.web.viewmodels import SecurityVM
from starlette.requests import Request

WEB_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web"


class _TestClock:
    def monotonic(self) -> float:
        return 5000.0

    def wall(self) -> datetime:
        return datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


def _signed_in_client(monkeypatch: pytest.MonkeyPatch, locale: str = "vi", account_name: str = "Mẹ") -> TestClient:
    with pytest.MonkeyPatch.context() as env:
        env.setenv("OGK_ENV", "dev")
        app = create_app()
    clock = _TestClock()
    monkeypatch.setitem(app.state._state, "presession", PreSessionCsrf(clock, frozenset({LOGIN, LOGIN_CODE})))
    monkeypatch.setitem(app.state._state, "parent_ip_limiter", TokenBucketLimiter(1000, 60, clock))
    monkeypatch.setitem(app.state._state, "trusted_proxies", frozenset())

    now = clock.wall()
    parent = ParentRecord(
        id=uuid.UUID("11111111-1111-4111-8111-111111111111"),
        role="parent",
        locale=locale,
        account_name_enc="Parent",
        pw_hash="p",
        totp_enabled=False,
        failed_logins=0,
        locked_until=None,
        totp_enabled_at=None,
    )
    session = SessionRecord(
        id_hash="h",
        parent_id=parent.id,
        expires_at=now,
        csrf_secret="c" * 24,  # pragma: allowlist secret
    )
    ctx = SessionContext(parent=parent, session=session)

    async def _override_page() -> Page:
        req = Request({"type": "http", "method": "GET", "path": "/security", "headers": [], "query_string": b""})
        return Page(req, ctx, [], account_name=account_name)

    app.dependency_overrides[get_uow] = lambda: None
    app.dependency_overrides[get_read_uow] = lambda: None
    app.dependency_overrides[current_session] = lambda: ctx
    app.dependency_overrides[current_parent] = lambda: None
    app.dependency_overrides[dashboard_page] = _override_page
    app.dependency_overrides[get_security_vm] = lambda: SecurityVM(totp_enabled=False)
    return TestClient(app)


def test_f5_account_menu_on_signed_in_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    vi = _signed_in_client(monkeypatch, locale="vi", account_name="Bố mẹ").get("/security?lang=vi")
    assert vi.status_code == 200
    assert '<details class="account-menu">' in vi.text
    assert "Bố mẹ" in vi.text
    assert "Cài đặt" in vi.text
    assert 'href="/security"' in vi.text
    assert 'aria-current="page"' in vi.text
    assert "data-logout" in vi.text
    nav_match = re.search(r"<nav class=\"nav-links\"[^>]*>(.*?)</nav>", vi.text, re.DOTALL)
    assert nav_match is not None
    assert "/security" not in nav_match.group(1)

    en_fallback = _signed_in_client(monkeypatch, locale="en", account_name="").get("/security?lang=en")
    assert en_fallback.status_code == 200
    assert "Account" in en_fallback.text
    assert "Settings" in en_fallback.text


def test_f5_settings_change_password_form(monkeypatch: pytest.MonkeyPatch) -> None:
    vi = _signed_in_client(monkeypatch, locale="vi").get("/security?lang=vi")
    assert vi.status_code == 200
    assert "data-change-pw-root" in vi.text
    assert 'data-url-change-pw="/api/v1/auth/change-password"' in vi.text
    assert 'name="current_password"' in vi.text
    assert 'name="new_password"' in vi.text
    assert 'name="repeat_password"' in vi.text
    assert "Đổi mật khẩu" in vi.text
    assert "Mật khẩu hiện tại" in vi.text
    assert "Mật khẩu mới" in vi.text
    assert "Nhập lại mật khẩu mới" in vi.text
    assert "Xác minh hai bước" in vi.text
    assert "disabled" not in vi.text.split("data-change-pw-root", 1)[1].split("</section>", 1)[0]

    en = _signed_in_client(monkeypatch, locale="en").get("/security?lang=en")
    assert en.status_code == 200
    assert "Change password" in en.text
    assert "Current password" in en.text
    assert "New password" in en.text
    assert "Repeat new password" in en.text
    assert "Two-step verification" in en.text


def test_f5_account_menu_hidden_on_anonymous_and_demo_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.MonkeyPatch.context() as env:
        env.setenv("OGK_ENV", "dev")
        app = create_app()
    clock = _TestClock()
    monkeypatch.setitem(app.state._state, "presession", PreSessionCsrf(clock, frozenset({LOGIN, LOGIN_CODE})))
    monkeypatch.setitem(app.state._state, "parent_ip_limiter", TokenBucketLimiter(1000, 60, clock))
    monkeypatch.setitem(app.state._state, "trusted_proxies", frozenset())
    client = TestClient(app)

    login_resp = client.get("/login?lang=en")
    assert login_resp.status_code == 200
    assert "account-menu" not in login_resp.text

    demo_resp = client.get("/web/demo/today?lang=en")
    assert demo_resp.status_code == 200
    assert "account-menu" not in demo_resp.text


def test_f5_account_menu_templates_no_safe_and_no_cdn() -> None:
    forbidden = re.compile(r"\|\s*safe\b|https?://|//cdn\.|innerHTML\s*=", re.IGNORECASE)
    for name in ("base.html", "security.html"):
        text = (WEB_DIR / "templates" / name).read_text(encoding="utf-8")
        assert not forbidden.search(text), f"Forbidden pattern in {name}"
