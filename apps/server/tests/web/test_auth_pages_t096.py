"""Owner: SV-UI · Task: T-096 — Parent registration and password reset web pages (F5, F6.1, F6.2)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from ogk_server.auth.presession import (
    LOGIN,
    RESET_CONFIRM,
    RESET_REQUEST,
    SIGNUP_CONFIRM,
    SIGNUP_REQUEST,
    PreSessionCsrf,
)
from ogk_server.main import app

WEB_DIR = Path(__file__).resolve().parents[2] / "ogk_server" / "web"
T096_TEMPLATES = (
    "login.html",
    "register.html",
    "complete_signup.html",
    "forgot_password.html",
    "reset_password.html",
)
T096_SCRIPTS = ("auth_request.js", "link_token.js")


class _TestClock:
    def monotonic(self) -> float:
        return 3000.0

    def wall(self) -> datetime:
        return datetime(2026, 12, 26, 12, 0, tzinfo=UTC)


def _client(monkeypatch: pytest.MonkeyPatch, *, reg_open: bool = True, mail_on: bool = True) -> TestClient:
    purposes = frozenset({LOGIN, SIGNUP_REQUEST, SIGNUP_CONFIRM, RESET_REQUEST, RESET_CONFIRM})
    monkeypatch.setitem(app.state._state, "presession", PreSessionCsrf(_TestClock(), purposes, key=b"k" * 32))
    monkeypatch.setitem(app.state._state, "registration_open", reg_open)
    monkeypatch.setitem(app.state._state, "mail_enabled", mail_on)
    return TestClient(app)


def test_f5_login_links_follow_registration_and_reset_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    both_on = _client(monkeypatch, reg_open=True, mail_on=True).get("/login?lang=en")
    assert both_on.status_code == 200
    assert 'href="/forgot-password"' in both_on.text
    assert 'href="/register"' in both_on.text
    assert 'aria-disabled="true"' not in both_on.text
    assert "#forgot-password" not in both_on.text
    assert "#register" not in both_on.text

    mail_only = _client(monkeypatch, reg_open=False, mail_on=True).get("/login?lang=en")
    assert mail_only.status_code == 200
    assert 'href="/forgot-password"' in mail_only.text
    assert 'href="/register"' not in mail_only.text

    both_off = _client(monkeypatch, reg_open=False, mail_on=False).get("/login?lang=en")
    assert both_off.status_code == 200
    assert 'href="/forgot-password"' not in both_off.text
    assert 'href="/register"' not in both_off.text


@pytest.mark.parametrize(
    ("path", "is_link_page", "vi_marker", "en_marker"),
    [
        ("/register", False, "Tạo tài khoản phụ huynh", "Create a parent account"),
        ("/complete-signup", True, "Hoàn tất đăng ký", "Finish creating your account"),
        ("/forgot-password", False, "Đặt lại mật khẩu", "Reset your password"),
        ("/reset-password", True, "Chọn mật khẩu mới", "Choose a new password"),
    ],
)
def test_f5_t096_pages_render_and_preserve_headers(
    monkeypatch: pytest.MonkeyPatch, path: str, is_link_page: bool, vi_marker: str, en_marker: str
) -> None:
    client = _client(monkeypatch, reg_open=True, mail_on=True)
    for lang, marker in (("vi", vi_marker), ("en", en_marker)):
        resp = client.get(f"{path}?lang={lang}")
        assert resp.status_code == 200, (path, lang, resp.text)
        assert resp.headers.get("cache-control") == "no-store"
        assert resp.headers.get("content-language") == lang
        vary = {v.strip().lower() for v in resp.headers.get("vary", "").split(",") if v.strip()}
        assert {"accept-language", "cookie"} <= vary
        if is_link_page:
            assert resp.headers.get("referrer-policy") == "no-referrer"
        assert marker in resp.text
        assert re.search(r'<meta\s+name="csrf-token"\s+content="[^"]+"', resp.text) is not None


@pytest.mark.parametrize("path", ["/register", "/forgot-password"])
def test_f5_register_and_forgot_have_offscreen_honeypot(monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    client = _client(monkeypatch, reg_open=True, mail_on=True)
    resp = client.get(f"{path}?lang=en")
    assert resp.status_code == 200
    assert 'name="homepage"' in resp.text
    assert 'aria-hidden="true"' in resp.text
    assert 'tabindex="-1"' in resp.text
    assert 'autocomplete="off"' in resp.text
    assert "Leave this field empty" in resp.text
    assert "hp-field" in resp.text
    assert 'href="/login"' in resp.text


def test_f5_link_token_js_clears_hash_and_never_stores_in_dom(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, reg_open=True, mail_on=True)
    link_js = client.get("/web/static/link_token.js")
    req_js = client.get("/web/static/auth_request.js")
    lang_js = client.get("/web/static/lang_switch.js")
    assert link_js.status_code == 200
    assert req_js.status_code == 200
    assert lang_js.status_code == 200

    assert "history.replaceState" in link_js.text
    assert "ogk:lang-changed" in lang_js.text
    assert "ogk:lang-changed" in link_js.text
    assert "encodeURIComponent(token)" in link_js.text
    assert "window.location.reload()" in link_js.text
    assert "X-CSRF-Token" in link_js.text
    assert "X-CSRF-Token" in req_js.text
    assert "localStorage" not in link_js.text
    assert "sessionStorage" not in link_js.text
    for code in (
        "signup_link_invalid",
        "reset_link_invalid",
        "csrf_failed",
        "password_length",
        "password_same",
        "name_invalid",
        "name_reserved",
        "rate_limited",
        "server_busy",
    ):
        assert code in link_js.text, code


def test_f5_t096_templates_no_safe_and_no_cdn() -> None:
    for name in T096_TEMPLATES:
        text = (WEB_DIR / "templates" / name).read_text(encoding="utf-8")
        assert "|safe" not in text and "| safe" not in text, name
        assert "http://" not in text and "https://" not in text and "//cdn" not in text, name
    for name in T096_SCRIPTS:
        text = (WEB_DIR / "static" / name).read_text(encoding="utf-8")
        assert "innerHTML" not in text, name
        assert "http://" not in text and "https://" not in text and "//cdn" not in text, name
