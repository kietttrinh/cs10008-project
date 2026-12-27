"""Owner: SV-UI · Task: T-099 — Parent two-step verification (TOTP & recovery codes) web UI (F5, F6)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from ogk_server.application.login import NotAuthenticated, SessionContext
from ogk_server.application.ports import ParentRecord, SessionRecord
from ogk_server.auth.deps import current_parent, current_session
from ogk_server.auth.presession import LOGIN, LOGIN_CODE, PreSessionCsrf
from ogk_server.infra.rate_limit import TokenBucketLimiter
from ogk_server.infra.uow import get_read_uow, get_uow
from ogk_server.main import create_app
from ogk_server.web.nav import safe_page_after_login
from ogk_server.web.pages import dashboard_page
from ogk_server.web.security_page import get_security_vm
from ogk_server.web.viewmodels import SecurityVM

WEB_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web"


class _TestClock:
    def monotonic(self) -> float:
        return 4000.0

    def wall(self) -> datetime:
        return datetime(2026, 12, 26, 12, 0, tzinfo=UTC)


def _dev_app():
    with pytest.MonkeyPatch.context() as env:
        env.setenv("OGK_ENV", "dev")
        return create_app()


def _fake_session(*, totp_enabled: bool = False) -> SessionContext:
    now = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
    parent = ParentRecord(
        id=uuid.UUID("11111111-1111-4111-8111-111111111111"),
        role="parent",
        locale="vi",
        account_name_enc="Parent",
        pw_hash="p",
        totp_enabled=totp_enabled,
        failed_logins=0,
        locked_until=None,
        totp_enabled_at=now if totp_enabled else None,
    )
    session = SessionRecord(
        id_hash="h",
        parent_id=parent.id,
        expires_at=now,
        csrf_secret="c" * 24,  # pragma: allowlist secret
    )
    return SessionContext(parent=parent, session=session)


def test_f5_login_step2_renders_code_only_and_restart_link() -> None:
    app = _dev_app()
    client = TestClient(app)

    # Demo login with totp=1 renders Step 2 only (no email/password, no 6-digit-only pattern)
    en = client.get("/web/demo/login?lang=en&totp=1")
    assert en.status_code == 200
    assert "Enter your verification code" in en.text
    assert 'name="code"' in en.text
    assert 'autocomplete="one-time-code"' in en.text
    assert 'pattern="[0-9]{6}"' not in en.text
    assert 'inputmode="numeric"' not in en.text
    assert 'maxlength="6"' not in en.text
    assert 'name="email"' not in en.text
    assert 'name="password"' not in en.text
    assert "/login?restart=1" in en.text
    assert "Use another account" in en.text

    vi = client.get("/web/demo/login?lang=vi&totp=1")
    assert vi.status_code == 200
    assert "Nhập mã xác minh" in vi.text
    assert "Dùng tài khoản khác" in vi.text


def test_f5_security_page_renders_off_and_on_states_and_nav(monkeypatch: pytest.MonkeyPatch) -> None:
    app = _dev_app()
    clock = _TestClock()
    monkeypatch.setitem(app.state._state, "presession", PreSessionCsrf(clock, frozenset({LOGIN, LOGIN_CODE})))
    monkeypatch.setitem(app.state._state, "parent_ip_limiter", TokenBucketLimiter(1000, 60, clock))
    monkeypatch.setitem(app.state._state, "trusted_proxies", frozenset())

    assert safe_page_after_login("/security") == "/security"

    # Unauthenticated GET /security redirects to /login?next=/security
    def _unauth() -> SessionContext:
        raise NotAuthenticated

    app.dependency_overrides[get_uow] = lambda: None
    app.dependency_overrides[get_read_uow] = lambda: None
    app.dependency_overrides[current_session] = _unauth
    anon_client = TestClient(app)
    anon = anon_client.get("/security", follow_redirects=False)
    assert anon.status_code == 303
    assert anon.headers["location"] == "/login?next=%2Fsecurity"

    # Authenticated Off state (VI + EN)
    ctx_off = _fake_session(totp_enabled=False)

    async def _override_page():
        from ogk_server.web.pages import Page
        from starlette.requests import Request

        req = Request({"type": "http", "method": "GET", "path": "/security", "headers": [], "query_string": b""})
        return Page(req, ctx_off, [])

    app.dependency_overrides[current_session] = lambda: ctx_off
    app.dependency_overrides[current_parent] = lambda: None
    app.dependency_overrides[dashboard_page] = _override_page
    app.dependency_overrides[get_security_vm] = lambda: SecurityVM(totp_enabled=False)

    client = TestClient(app)
    off_vi = client.get("/security?lang=vi")
    assert off_vi.status_code == 200
    assert off_vi.headers.get("cache-control") == "no-store"
    assert off_vi.headers.get("content-language") == "vi"
    assert "Xác minh hai bước" in off_vi.text
    assert "Đang tắt." in off_vi.text
    assert "/api/v1/auth/totp/setup" in off_vi.text
    assert 'href="/security"' in off_vi.text

    # Authenticated On state (EN)
    ctx_on = _fake_session(totp_enabled=True)
    app.dependency_overrides[current_session] = lambda: ctx_on
    app.dependency_overrides[get_security_vm] = lambda: SecurityVM(
        totp_enabled=True, enabled_at="2026-12-26T12:00:00+00:00", recovery_codes_left=8
    )

    on_en = client.get("/security?lang=en")
    assert on_en.status_code == 200
    assert on_en.headers.get("cache-control") == "no-store"
    assert "8 recovery codes left." in on_en.text or "Còn 8 mã khôi phục." in on_en.text
    assert "19:00" in on_en.text  # 12:00 UTC converted to Asia/Ho_Chi_Minh (+07:00)
    assert "/api/v1/auth/totp/recovery-codes" in on_en.text
    assert "/api/v1/auth/totp/disable" in on_en.text
    assert 'data-security-state="on"' in on_en.text


def test_f5_security_js_error_mapping_and_assets() -> None:
    app = _dev_app()
    client = TestClient(app)
    sec_js = client.get("/web/static/security.js")
    login_js = client.get("/web/static/login.js")
    assert sec_js.status_code == 200
    assert login_js.status_code == 200

    for code in (
        "mfa_code_invalid",
        "mfa_session_expired",
        "csrf_failed",
        "account_locked",
        "rate_limited",
        "mfa_required",
    ):
        assert code in login_js.text, code

    for code in (
        "mfa_code_invalid",
        "wrong_password",
        "csrf_failed",
        "totp_setup_expired",
        "totp_already_enabled",
        "totp_not_enabled",
        "account_locked",
        "rate_limited",
    ):
        assert code in sec_js.text, code
    assert "clearSetupDom" in sec_js.text
    assert "otpauth://totp/" in sec_js.text
    assert 'setAttribute("d"' in sec_js.text or "setAttribute('d'" in sec_js.text


def test_f5_security_templates_no_safe_and_no_cdn() -> None:
    for name in ("login.html", "security.html", "base.html"):
        text = (WEB_DIR / "templates" / name).read_text(encoding="utf-8")
        assert "|safe" not in text and "| safe" not in text, name
        assert "http://" not in text and "https://" not in text and "//cdn" not in text, name
    for name in ("login.js", "security.js"):
        text = (WEB_DIR / "static" / name).read_text(encoding="utf-8")
        assert "innerHTML" not in text, name
        assert "http://" not in text and "https://" not in text and "//cdn" not in text, name
