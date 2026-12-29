"""Parent signup over HTTP: ``POST /auth/register``, ``POST /auth/register/confirm`` and their pages.

Spec T-085 §3.2–§3.8, §3.15: the switch (404), the per-IP bucket before the body, ``Origin`` + the
pre-session token of the form's purpose, honeypot and time trap, one queued job and the same 202 for
every email, the confirm's 201 + session, its 400/422 codes, no PII in the logs, the pages (404 until
T-096 adds their templates) and the login page's flags.

Owner: SV-Server · Task: T-085, T-123
"""

from __future__ import annotations

import asyncio
import re
import threading
import unicodedata
import uuid
from contextlib import contextmanager
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import anyio
import pytest
from argon2 import PasswordHasher
from jinja2 import ChoiceLoader, DictLoader
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.mail_jobs import MailOutbox
from ogk_server.application.ports import EncryptedColumn
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.presession import LOGIN, RESET_CONFIRM, RESET_REQUEST, SIGNUP_CONFIRM, SIGNUP_REQUEST
from ogk_server.infra.mail import FakeMailSender
from ogk_server.infra.models import AuditLog, Parent, ParentSession, SignupRequest
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.web import routes as web_routes
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterator

    import httpx
    from conftest import Family
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock
    from ogk_server.infra.db import Database
    from ogk_server.settings import Settings

    from .conftest import OpenSession

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.40"
PUBLIC_ORIGIN = "https://ogk.test"  # OGK_PUBLIC_ORIGIN of the test app (tests/api/conftest.py)
EMAIL = "lan@ogk.example"
GOOD_PW = "a long enough secret"  # test-only
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
SID_COOKIE = re.compile(r"^__Host-ogk_sid=[A-Za-z0-9_-]{43}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200$")
OLD_EXPIRED = "ogk_sid=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"  # the name before T-124
LINK = re.compile(r"https://ogk\.test/complete-signup#t=([A-Za-z0-9_-]{43})")
SMTP: dict[str, Any] = {
    "smtp_host": "127.0.0.1",
    "smtp_port": 1025,
    "smtp_security": "none",
    "smtp_from": "no-reply@ogk.example",
    "operator_contact": "help@ogk.example",
}


@pytest.fixture
def mail_settings() -> dict[str, Any]:
    """What the test server adds to the conftest settings; a test overrides it to close the switch."""
    return SMTP


@pytest.fixture
def settings(settings: Settings, mail_settings: dict[str, Any]) -> Settings:
    return settings.model_copy(update=mail_settings)


@pytest.fixture
def mailer(app: FastAPI) -> FakeMailSender:
    fake = FakeMailSender()
    app.state.mailer = fake
    app.state.mail_outbox = MailOutbox(fake)
    app.state.passwords = PasswordService(CHEAP)
    return fake


async def _drain(app: FastAPI) -> None:
    """Run the queued jobs, then wait for the mails they posted."""
    await app.state.mail_jobs.drain()
    await app.state.mail_outbox.drain()


def _form(app: FastAPI, clock: FixedClock, purpose: str, *, wait: float = 2) -> dict[str, str]:
    """The headers a page's form sends: cookie, token, ``Origin``; ``wait`` seconds after the page."""
    cookie, token = app.state.presession.issue(purpose)
    clock.advance(timedelta(seconds=wait))
    return {"Cookie": f"__Host-ogk_pre={cookie}", "X-CSRF-Token": token, "Origin": PUBLIC_ORIGIN}


async def _register(call: Call, app: FastAPI, clock: FixedClock, body: dict[str, Any], **kw: Any) -> httpx.Response:
    """Sends the consent of the register page unless ``body`` says otherwise."""
    headers = kw.pop("headers", None) or _form(app, clock, SIGNUP_REQUEST)
    sent = {"consent_accepted": True, **body}
    return await call("POST", "/api/v1/auth/register", json=sent, headers=headers, peer=kw.pop("peer", PARENT_IP))


async def _link_token(call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender) -> str:
    response = await _register(call, app, clock, {"email": EMAIL, "locale": "vi"})
    assert response.status_code == 202, response.text
    await _drain(app)
    match = LINK.search(mailer.sent[-1].body)
    assert match, mailer.sent[-1].body
    return match.group(1)


async def _confirm(call: Call, app: FastAPI, clock: FixedClock, body: dict[str, Any]) -> httpx.Response:
    headers = _form(app, clock, SIGNUP_CONFIRM)
    return await call("POST", "/api/v1/auth/register/confirm", json=body, headers=headers, peer=PARENT_IP)


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def _count(db: Database, model: type[Any]) -> int:
    async with db.sessions() as session:
        return int(await session.scalar(select(func.count()).select_from(model)) or 0)


# --- POST /auth/register ------------------------------------------------------------------------


async def test_f5_register_answers_202_and_queues_one_link_mail(
    call: Call, app: FastAPI, clock: FixedClock, db: Database, mailer: FakeMailSender
) -> None:
    headers = _form(app, clock, SIGNUP_REQUEST)
    with no_database(app):  # holds the job back, so the checks inside cannot race the worker
        response = await _register(call, app, clock, {"email": EMAIL, "locale": "en"}, headers=headers)
        assert response.status_code == 202, response.text
        assert response.json() == {"status": "signup_requested"}
        assert response.headers["cache-control"] == "no-store"
        assert mailer.sent == []  # the handler only queues; the guard proves it wrote no row
    # No row count here: leaving the block queues the job and the worker may already run it.
    await _drain(app)
    assert [m.to for m in mailer.sent] == [EMAIL]
    assert mailer.sent[0].purpose == "signup"
    assert LINK.search(mailer.sent[0].body)
    assert await _count(db, SignupRequest) == 1


async def test_f5_register_existing_email_gets_the_same_202_and_no_mail(
    call: Call, app: FastAPI, clock: FixedClock, db: Database, mailer: FakeMailSender
) -> None:
    pid, cipher = uuid.uuid4(), app.state.field_cipher
    async with db.sessions() as session, session.begin():
        session.add(
            Parent(
                id=pid,
                email_enc=cipher.encrypt(EncryptedColumn.PARENT_EMAIL, pid, EMAIL),
                email_hash=app.state.email_hasher.hash(EMAIL),
                pw_hash=CHEAP.hash(GOOD_PW),
                account_name_enc=cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, pid, "Lan"),
            )
        )
    response = await _register(call, app, clock, {"email": EMAIL})
    assert (response.status_code, response.json()) == (202, {"status": "signup_requested"})
    await _drain(app)
    assert mailer.sent == []


@pytest.mark.parametrize(("extra", "wait"), [({"homepage": "https://spam.invalid"}, 2), ({}, 1)])
async def test_f5_register_traps_answer_202_and_queue_nothing(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, extra: dict[str, str], wait: float
) -> None:
    headers = _form(app, clock, SIGNUP_REQUEST, wait=wait)
    response = await _register(call, app, clock, {"email": EMAIL, **extra}, headers=headers)
    assert (response.status_code, response.json()) == (202, {"status": "signup_requested"})
    await _drain(app)
    assert mailer.sent == []


@pytest.mark.parametrize(
    "body",
    [
        {"email": "no-at-sign"},
        {"email": "x<attacker@evil.example>"},  # sec-review M1
        {"email": EMAIL, "locale": "fr"},
        {"email": EMAIL, "admin": True},
        {"email": 5},
        {"email": EMAIL, "consent_accepted": False},  # T-123: only a real ``true`` is a consent
        {"email": EMAIL, "consent_accepted": "true"},
        {"email": EMAIL, "consent_accepted": 1},
        {"email": EMAIL, "consent_accepted": None},
    ],
)
async def test_f5_register_bad_body_is_422(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, body: dict[str, Any]
) -> None:
    assert (await _register(call, app, clock, body)).status_code == 422


async def test_f5_register_without_the_consent_sends_no_mail(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, db: Database
) -> None:
    """T-123: the browser's check can be skipped, the server's cannot."""
    headers = _form(app, clock, SIGNUP_REQUEST)
    refused = await call("POST", "/api/v1/auth/register", json={"email": EMAIL}, headers=headers, peer=PARENT_IP)
    _assert_problem(refused, 422, "invalid_request")
    await _drain(app)
    assert mailer.sent == []
    async with db.sessions() as session:
        assert await session.scalar(select(func.count()).select_from(SignupRequest)) == 0


async def test_f5_register_bucket_is_10_per_hour_per_ip_before_the_body(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    for _ in range(10):
        assert (await _register(call, app, clock, {"email": EMAIL})).status_code == 202
    limited = await call("POST", "/api/v1/auth/register", content=b"not json", peer=PARENT_IP)
    _assert_problem(limited, 429, "rate_limited")
    assert 1 <= int(limited.headers["Retry-After"]) <= 360
    other_ip = await _register(call, app, clock, {"email": EMAIL}, peer="198.51.100.41")
    assert other_ip.status_code == 202


@pytest.mark.parametrize("case", ["no_origin", "foreign_origin", "no_token", "wrong_purpose", "no_cookie"])
async def test_f5_register_csrf_matrix_is_403(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, case: str
) -> None:
    headers = _form(app, clock, LOGIN if case == "wrong_purpose" else SIGNUP_REQUEST)
    if case == "no_origin":
        del headers["Origin"]
    elif case == "foreign_origin":
        headers["Origin"] = "https://evil.invalid"
    elif case == "no_token":
        del headers["X-CSRF-Token"]
    elif case == "no_cookie":
        del headers["Cookie"]
    response = await _register(call, app, clock, {"email": EMAIL}, headers=headers)
    _assert_problem(response, 403, "csrf_failed")
    await _drain(app)
    assert mailer.sent == []


async def test_f5_register_logs_carry_no_email(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    with capture_logs() as logs:
        await _register(call, app, clock, {"email": EMAIL})
        await _drain(app)
    assert "lan" not in repr(logs)
    assert mailer.sent


# --- switch closed -------------------------------------------------------------------------------


@pytest.mark.parametrize("mail_settings", [{}, {**SMTP, "registration": "closed"}], ids=["no_smtp", "closed"])
async def test_f5_signup_switch_off_is_404_everywhere(call: Call, app: FastAPI, clock: FixedClock) -> None:
    assert app.state.registration_open is False
    _assert_problem(await _register(call, app, clock, {"email": EMAIL}), 404, "not_found")
    confirm = await _confirm(call, app, clock, {"token": "x", "password": GOOD_PW, "account_name": "Lan"})
    _assert_problem(confirm, 404, "not_found")
    assert (await call("GET", "/register", peer=PARENT_IP)).status_code == 404
    assert (await call("GET", "/complete-signup", peer=PARENT_IP)).status_code == 404


# --- POST /auth/register/confirm -----------------------------------------------------------------


async def test_f5_confirm_creates_the_account_and_opens_a_session(
    call: Call, app: FastAPI, clock: FixedClock, db: Database, mailer: FakeMailSender
) -> None:
    token = await _link_token(call, app, clock, mailer)
    response = await _confirm(call, app, clock, {"token": token, "password": GOOD_PW, "account_name": "Mẹ Lan"})
    assert response.status_code == 201, response.text
    cookies = response.headers.get_list("set-cookie")
    assert any(SID_COOKIE.fullmatch(c) for c in cookies), cookies
    assert any(c.startswith("__Host-ogk_pre=;") for c in cookies)
    assert OLD_EXPIRED in cookies
    assert await _count(db, Parent) == 1
    assert await _count(db, ParentSession) == 1
    async with db.sessions() as session:
        actions = list(await session.scalars(select(AuditLog.action)))
    assert actions == ["parent.registered"]
    sid = next(c for c in cookies if c.startswith("__Host-ogk_sid=")).split(";")[0]
    who = await call("GET", "/api/v1/auth/session", headers={"Cookie": sid}, peer=PARENT_IP)
    assert who.status_code == 200, who.text


async def test_f5_confirm_link_is_single_use(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    token = await _link_token(call, app, clock, mailer)
    body = {"token": token, "password": GOOD_PW, "account_name": "Lan"}
    assert (await _confirm(call, app, clock, body)).status_code == 201
    _assert_problem(await _confirm(call, app, clock, body), 400, "signup_link_invalid")


async def test_f5_confirm_expired_link_is_400(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    token = await _link_token(call, app, clock, mailer)
    clock.advance(timedelta(minutes=15, seconds=1))
    response = await _confirm(call, app, clock, {"token": token, "password": GOOD_PW, "account_name": "Lan"})
    _assert_problem(response, 400, "signup_link_invalid")


@pytest.mark.parametrize(
    ("password", "name", "code"),
    [
        ("short", "Lan", "password_length"),
        (GOOD_PW, "OGK Support", "name_reserved"),
        (GOOD_PW, "Lan 🙂", "name_invalid"),
    ],
)
async def test_f5_confirm_rule_errors_are_422_and_keep_the_link(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, password: str, name: str, code: str
) -> None:
    token = await _link_token(call, app, clock, mailer)
    response = await _confirm(call, app, clock, {"token": token, "password": password, "account_name": name})
    _assert_problem(response, 422, code)
    retry = await _confirm(call, app, clock, {"token": token, "password": GOOD_PW, "account_name": "Lan"})
    assert retry.status_code == 201, retry.text


@pytest.mark.parametrize("token", ["", "x" * 43, "!" * 43])
async def test_f5_confirm_unknown_or_malformed_token_is_400(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, token: str
) -> None:
    response = await _confirm(call, app, clock, {"token": token, "password": GOOD_PW, "account_name": "Lan"})
    _assert_problem(response, 400, "signup_link_invalid")


async def test_f5_confirm_oversized_fields_are_422(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    body = {"token": "x" * 257, "password": GOOD_PW, "account_name": "Lan"}
    assert (await _confirm(call, app, clock, body)).status_code == 422
    body = {"token": "x", "password": "p" * 1025, "account_name": "Lan"}
    assert (await _confirm(call, app, clock, body)).status_code == 422
    body = {"token": "x", "password": GOOD_PW, "account_name": "L" * 129}
    assert (await _confirm(call, app, clock, body)).status_code == 422


async def test_f5_confirm_needs_its_own_purpose_token(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    token = await _link_token(call, app, clock, mailer)
    headers = _form(app, clock, SIGNUP_REQUEST)
    body = {"token": token, "password": GOOD_PW, "account_name": "Lan"}
    response = await call("POST", "/api/v1/auth/register/confirm", json=body, headers=headers, peer=PARENT_IP)
    _assert_problem(response, 403, "csrf_failed")


async def test_f5_confirm_bucket_is_10_per_minute_per_ip(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    body = {"token": "x" * 43, "password": GOOD_PW, "account_name": "Lan"}
    path = "/api/v1/auth/register/confirm"
    for _ in range(10):  # no wait: the confirm has no time trap, and a still clock refills nothing
        headers = _form(app, clock, SIGNUP_CONFIRM, wait=0)
        assert (await call("POST", path, json=body, headers=headers, peer=PARENT_IP)).status_code == 400
    limited = await call("POST", "/api/v1/auth/register/confirm", content=b"{", peer=PARENT_IP)
    _assert_problem(limited, 429, "rate_limited")


async def test_f5_confirm_logs_carry_no_email_name_or_token(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    token = await _link_token(call, app, clock, mailer)
    with capture_logs() as logs:
        await _confirm(call, app, clock, {"token": token, "password": GOOD_PW, "account_name": "Mẹ Lan"})
    text = repr(logs)
    assert "parent_registered" in text
    for secret in (EMAIL, "Lan", token, GOOD_PW):
        assert secret not in text


# --- pages ---------------------------------------------------------------------------------------


async def test_f5_signup_pages_render_once_templates_exist(call: Call, mailer: FakeMailSender) -> None:
    assert (await call("GET", "/register", peer=PARENT_IP)).status_code == 200
    assert (await call("GET", "/complete-signup", peer=PARENT_IP)).status_code == 200


@pytest.fixture
def page_templates(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand-ins for SV-UI's T-096 templates: the token and the link lifetime the page shows."""
    page = '<meta name="csrf-token" content="{{ csrf_token }}"><p>{{ vm.link_minutes }}</p>'
    stubs = DictLoader({"register.html": page, "complete_signup.html": page})
    monkeypatch.setattr(web_routes.templates.env, "loader", ChoiceLoader([stubs, web_routes.templates.env.loader]))


@pytest.mark.parametrize(("path", "purpose"), [("/register", SIGNUP_REQUEST), ("/complete-signup", SIGNUP_CONFIRM)])
async def test_f5_signup_page_issues_its_purpose_token(
    call: Call, app: FastAPI, page_templates: None, path: str, purpose: str
) -> None:
    page = await call("GET", path, peer=PARENT_IP)
    assert page.status_code == 200, page.text
    assert page.headers["cache-control"] == "no-store"
    if path == "/complete-signup":
        assert page.headers["referrer-policy"] == "no-referrer"
    assert "<p>15</p>" in page.text
    cookie = page.headers["set-cookie"].split(";")[0].split("=", 1)[1]
    token = re.search(r'content="([^"]+)"', page.text)
    assert token
    assert app.state.presession.verify(purpose, cookie, token.group(1)) is not None
    assert app.state.presession.verify(LOGIN, cookie, token.group(1)) is None


@pytest.mark.parametrize(("mail_settings", "shown"), [(SMTP, True), ({}, False)], ids=["smtp", "no_smtp"])
async def test_f5_login_page_shows_the_signup_and_reset_flags(
    call: Call, app: FastAPI, monkeypatch: pytest.MonkeyPatch, shown: bool
) -> None:
    seen: list[Any] = []
    real = web_routes.templates.TemplateResponse

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(kwargs["context"]["vm"])
        return real(*args, **kwargs)

    monkeypatch.setattr(web_routes.templates, "TemplateResponse", spy)
    assert (await call("GET", "/login", peer=PARENT_IP)).status_code == 200
    assert (seen[0].registration_open, seen[0].password_reset_available) == (shown, shown)


async def _login(call: Call, app: FastAPI, clock: FixedClock, password: str, peer: str = PARENT_IP) -> httpx.Response:
    body = {"email": EMAIL, "password": password}
    return await call("POST", "/api/v1/auth/login", json=body, headers=_form(app, clock, LOGIN), peer=peer)


async def test_wrong_logins_before_signup_do_not_lock_the_new_account(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    """Review #145: the unknown-email throttle kept answering 423 for 15 minutes after the signup."""
    for i in range(5):
        response = await _login(call, app, clock, "wrong password!", peer=f"198.51.100.{i + 50}")
    _assert_problem(response, 423, "account_locked")
    token = await _link_token(call, app, clock, mailer)
    confirmed = await _confirm(call, app, clock, {"token": token, "password": GOOD_PW, "account_name": "Lan"})
    assert confirmed.status_code == 201, confirmed.text
    assert (await _login(call, app, clock, GOOD_PW)).status_code == 200


# --- D6: a full Argon2 queue -------------------------------------------------------------------


async def test_f5_busy_hasher_makes_login_and_both_confirms_503(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spec T-085 D6: ``server_busy`` with ``Retry-After: 5`` before any hashing; the mail forms still work."""
    monkeypatch.setattr(app.state.passwords, "busy", lambda: True)
    cases = [
        ("/api/v1/auth/login", LOGIN, {"email": EMAIL, "password": GOOD_PW}),
        ("/api/v1/auth/register/confirm", SIGNUP_CONFIRM, {"token": "x", "password": GOOD_PW, "account_name": "Lan"}),
        ("/api/v1/auth/password-reset/confirm", RESET_CONFIRM, {"token": "x", "new_password": GOOD_PW}),
    ]
    for path, purpose, body in cases:
        response = await call("POST", path, json=body, headers=_form(app, clock, purpose), peer=PARENT_IP)
        _assert_problem(response, 503, "server_busy")
        assert response.headers["retry-after"] == "5"
    assert (await _register(call, app, clock, {"email": EMAIL})).status_code == 202  # no hashing there


async def test_f5_busy_check_comes_after_csrf(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app.state.passwords, "busy", lambda: True)
    body = {"token": "x", "password": GOOD_PW, "account_name": "Lan"}
    response = await call("POST", "/api/v1/auth/register/confirm", json=body, peer=PARENT_IP)
    _assert_problem(response, 403, "csrf_failed")


async def test_busy_after_the_route_check_is_still_503(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review #145: the queue can fill between the route's check and the hash; the service refuses too."""
    token = await _link_token(call, app, clock, mailer)
    answers = iter([False, True])  # the route sees a free queue, ``PasswordService`` a full one
    monkeypatch.setattr(app.state.passwords, "busy", lambda: next(answers))
    response = await _confirm(call, app, clock, {"token": token, "password": GOOD_PW, "account_name": "Lan"})
    _assert_problem(response, 503, "server_busy")
    assert response.headers["retry-after"] == "5"


@pytest.fixture
def lang_templates(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand-ins for the four T-096 templates that print only the page language."""
    names = ("register.html", "complete_signup.html", "forgot_password.html", "reset_password.html")
    stubs = DictLoader(dict.fromkeys(names, "<html lang={{ lang }}>"))
    monkeypatch.setattr(web_routes.templates.env, "loader", ChoiceLoader([stubs, web_routes.templates.env.loader]))


@pytest.mark.parametrize("path", ["/register", "/complete-signup", "/forgot-password", "/reset-password"])
@pytest.mark.parametrize(
    ("query", "cookie", "accept", "expected"),
    [
        ("", None, "en-US,en;q=0.9", "en"),  # the browser's language, as the mail uses it
        ("", None, None, "vi"),
        ("?lang=en", None, "vi", "en"),  # an explicit choice wins
        ("", "en", "vi", "en"),
        ("?lang=vi", "en", "en", "vi"),
        ("?lang=fr", None, "en", "en"),  # an unsupported choice is skipped
        ("?lang=fr", "en", "vi", "en"),  # review #145 round 2: ... and does not hide a valid cookie
    ],
)
async def test_anonymous_pages_follow_lang_and_accept_language(
    call: Call,
    mailer: FakeMailSender,
    lang_templates: None,
    path: str,
    query: str,
    cookie: str | None,
    accept: str | None,
    expected: str,
) -> None:
    """Review #145: the pages read only ``ogk_lang`` (set by nothing), so they were always Vietnamese."""
    headers = {k: v for k, v in {"Accept-Language": accept, "Cookie": cookie and f"ogk_lang={cookie}"}.items() if v}
    page = await call("GET", path + query, headers=headers, peer=PARENT_IP)
    assert page.status_code == 200, page.text
    assert page.text == f"<html lang={expected}>"


@pytest.mark.parametrize("path", ["/register", "/complete-signup", "/forgot-password", "/reset-password"])
async def test_language_switch_works_on_the_anonymous_pages(
    call: Call, mailer: FakeMailSender, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    """T-072's VI/EN form in ``base.html`` sends the page's own token, whose purpose is not ``login``."""
    names = ("register.html", "complete_signup.html", "forgot_password.html", "reset_password.html")
    stubs = DictLoader(dict.fromkeys(names, "{{ csrf_token }} {{ next_path }}"))
    monkeypatch.setattr(web_routes.templates.env, "loader", ChoiceLoader([stubs, web_routes.templates.env.loader]))
    page = await call("GET", path, peer=PARENT_IP)
    token, next_path = page.text.split()
    assert next_path == path
    assert page.headers["content-language"] == "vi"
    cookie = page.headers["set-cookie"].split(";")[0]
    form = {"locale": "en", "next": next_path}
    switched = await call(
        "POST", "/web/prefs/locale", data=form, headers={"X-CSRF-Token": token, "Cookie": cookie}, peer=PARENT_IP
    )
    assert switched.status_code == 303, switched.text
    assert switched.headers["location"] == path
    forged = await call(
        "POST", "/web/prefs/locale", data=form, headers={"X-CSRF-Token": "x.y", "Cookie": cookie}, peer=PARENT_IP
    )
    assert forged.status_code == 403


@pytest.mark.parametrize("path", ["/register", "/complete-signup", "/forgot-password", "/reset-password"])
async def test_f6_2_locale_on_anonymous_page_while_signed_in(
    call: Call, db: Database, mailer: FakeMailSender, family: Family, open_session: OpenSession, path: str
) -> None:
    """The page's own token sets this browser's cookie; it must not change the signed-in account."""
    login = await open_session(family.parent_id)
    page = await call("GET", path, headers=login.headers(csrf=None, origin=None))
    found = re.search(r'name="csrf-token" content="([^"]+)"', page.text)
    assert found is not None
    headers = login.headers(csrf=found[1])
    headers["Cookie"] += "; " + page.headers["set-cookie"].split(";")[0]
    body = {"locale": "en", "next": path}

    no_pre_cookie = login.headers(csrf=found[1])
    assert (await call("POST", "/web/prefs/locale", headers=no_pre_cookie, data=body)).status_code == 403

    for origin in (PUBLIC_ORIGIN, "null"):  # "null": the form post without fetch, from a no-referrer page
        sent = {**headers, "Origin": origin}
        switched = await call("POST", "/web/prefs/locale", headers=sent, data=body)
        assert (switched.status_code, switched.headers.get("location")) == (303, path)
        assert "ogk_lang=en" in switched.headers["set-cookie"]
    shown = await call("GET", path, headers={"Cookie": f"{headers['Cookie']}; ogk_lang=en"})
    assert shown.headers["content-language"] == "en"
    async with db.read_sessions() as session:
        assert await session.scalar(select(Parent.locale).where(Parent.id == family.parent_id)) == "vi"


async def test_login_page_follows_accept_language(call: Call) -> None:
    page = await call("GET", "/login", headers={"Accept-Language": "en"}, peer=PARENT_IP)
    assert '<html lang="en">' in page.text


async def test_login_page_has_a_server_busy_message(call: Call) -> None:
    """Review #145: login can answer 503 ``server_busy``; the page showed "Invalid email or password"."""
    page = await call("GET", "/login?lang=en", peer=PARENT_IP)
    assert 'data-err-server-busy="The server is busy. Please try again in a few seconds."' in page.text
    script = (web_routes.STATIC_DIR / "login.js").read_text(encoding="utf-8")
    assert 'code === "server_busy" || status === 503' in script
    assert script.index("server_busy") < script.index("return ds.errInvalidCredentials")


# --- review #145: tests asked for ----------------------------------------------------------------


@contextmanager
def no_database(app: FastAPI) -> Iterator[None]:
    """Any unit of work or session opened inside the block fails the test. Jobs submitted meanwhile
    are held back and queued at the end, so only the request handler runs without a database."""

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the request handler touched the database")

    jobs = app.state.mail_jobs
    held: list[Any] = []
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(SqlUnitOfWork, "__aenter__", refuse)
        patch.setattr(async_sessionmaker, "__call__", refuse)  # a session opened without a unit of work
        patch.setattr(jobs, "submit", held.append)
        yield
    for job in held:
        jobs.submit(job)


async def test_no_database_guard_catches_both_kinds_of_access(app: FastAPI, clock: FixedClock, db: Database) -> None:
    with no_database(app):
        with pytest.raises(AssertionError, match="touched the database"):
            async with SqlUnitOfWork(db.sessions, clock):
                pass
        with pytest.raises(AssertionError, match="touched the database"):
            db.read_sessions()


async def _add_parent(app: FastAPI, db: Database, email: str = EMAIL) -> None:
    pid, cipher = uuid.uuid4(), app.state.field_cipher
    async with db.sessions() as session, session.begin():
        session.add(
            Parent(
                id=pid,
                email_enc=cipher.encrypt(EncryptedColumn.PARENT_EMAIL, pid, email),
                email_hash=app.state.email_hasher.hash(email),
                pw_hash=CHEAP.hash(GOOD_PW),
                account_name_enc=cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, pid, "Lan"),
            )
        )


@pytest.mark.parametrize("case", ["new_email", "has_account", "honeypot", "too_fast"])
async def test_register_handler_does_no_database_work(
    call: Call, app: FastAPI, clock: FixedClock, db: Database, mailer: FakeMailSender, case: str
) -> None:
    """Review #145: every case takes the same path in the handler, which only queues (§3.3)."""
    if case == "has_account":
        await _add_parent(app, db)
    body = {"email": EMAIL, **({"homepage": "x"} if case == "honeypot" else {})}
    headers = _form(app, clock, SIGNUP_REQUEST, wait=1 if case == "too_fast" else 2)
    with no_database(app):
        response = await _register(call, app, clock, body, headers=headers)
    assert (response.status_code, response.json()) == (202, {"status": "signup_requested"})
    await _drain(app)  # the job may use the database
    assert len(mailer.sent) == (1 if case == "new_email" else 0)


async def test_signup_bucket_is_a_burst_of_10_then_one_every_6_minutes(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    """Review #145: the exact ``Retry-After``, the refill, and the other flows' buckets untouched."""
    for _ in range(10):  # wait=0: the time trap answers 202 too, and the clock stands still
        response = await _register(
            call, app, clock, {"email": EMAIL}, headers=_form(app, clock, SIGNUP_REQUEST, wait=0)
        )
        assert response.status_code == 202
    limited = await _register(call, app, clock, {"email": EMAIL}, headers=_form(app, clock, SIGNUP_REQUEST, wait=0))
    _assert_problem(limited, 429, "rate_limited")
    assert limited.headers["Retry-After"] == "360"
    login = await _login(call, app, clock, "wrong password!")
    _assert_problem(login, 401, "invalid_credentials")  # the login bucket is its own
    reset = await call(
        "POST",
        "/api/v1/auth/password-reset/request",
        json={"email": EMAIL},
        headers=_form(app, clock, RESET_REQUEST),
        peer=PARENT_IP,
    )
    assert reset.status_code == 202  # so is the reset bucket
    clock.advance(timedelta(minutes=6))
    assert (await _register(call, app, clock, {"email": EMAIL})).status_code == 202


def _heartbeat(device_id: uuid.UUID) -> dict[str, Any]:
    return {
        "device_id": str(device_id),
        "agent_version": "0.3.1",
        "policy_version": 1,
        "state": "ACTIVE",
        "used_today_sec": 60,
        "budget_used": {},
        "outbox_len": 0,
        "mono_uptime_sec": 120,
        "wall_clock_skew_sec": 0,
        "flags": [],
    }


async def test_health_and_heartbeat_answer_while_a_confirm_hashes(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, family: Family
) -> None:
    """Review #145: through the real routes, Argon2 runs in a worker thread, off the event loop."""
    token = await _link_token(call, app, clock, mailer)
    entered, gate = threading.Event(), threading.Event()

    class Blocking(PasswordHasher):
        def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
            entered.set()
            gate.wait(5)
            return CHEAP.hash(password)

    app.state.passwords = PasswordService(Blocking(time_cost=1, memory_cost=8, parallelism=1))
    body = {"token": token, "password": GOOD_PW, "account_name": "Lan"}
    confirm = asyncio.create_task(_confirm(call, app, clock, body))
    try:
        with anyio.fail_after(3):
            assert await anyio.to_thread.run_sync(entered.wait, 3)
            health = await call("GET", "/healthz")
            bearer = {"Authorization": f"Bearer {app.state.tokens.issue_access(family.device_id)}"}
            beat = await call("POST", "/api/v1/heartbeat", json=_heartbeat(family.device_id), headers=bearer)
        assert (health.status_code, beat.status_code) == (200, 200), beat.text
        assert not confirm.done()  # still hashing
    finally:
        gate.set()
    assert (await confirm).status_code == 201


async def test_password_spaces_are_kept_end_to_end(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    """Review #145 (§3.5): the password is used exactly as typed, never stripped."""
    spaced = "  spaces at both ends  "  # test-only
    token = await _link_token(call, app, clock, mailer)
    confirmed = await _confirm(call, app, clock, {"token": token, "password": spaced, "account_name": "Lan"})
    assert confirmed.status_code == 201, confirmed.text
    assert (await _login(call, app, clock, spaced)).status_code == 200
    _assert_problem(await _login(call, app, clock, spaced.strip()), 401, "invalid_credentials")


@pytest.mark.parametrize("password", ["", "short", "p" * 129, "p" * 1024])
async def test_every_password_length_error_is_422_before_the_token(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, password: str
) -> None:
    """Review #145 nit: a short password with a bad token was 400; empty or 129 was ``invalid_request``."""
    response = await _confirm(call, app, clock, {"token": "bad", "password": password, "account_name": "Lan"})
    _assert_problem(response, 422, "password_length")


async def test_a_32_letter_vietnamese_name_sent_in_nfd_is_accepted(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    """Review #145 nit: NFD spends up to 3 code points on one letter; the 32 limit applies after NFC."""
    name = unicodedata.normalize("NFD", "Ệ" * 32)
    assert len(name) == 96
    token = await _link_token(call, app, clock, mailer)
    response = await _confirm(call, app, clock, {"token": token, "password": GOOD_PW, "account_name": name})
    assert response.status_code == 201, response.text


async def test_signup_cannot_preregister_victim_email(
    call: Call, app: FastAPI, clock: FixedClock, db: Database, mailer: FakeMailSender
) -> None:
    """Spec §2.1: asking for a victim's address creates nothing; only the mailed token can."""
    response = await _register(call, app, clock, {"email": "victim@example.test"})
    assert response.status_code == 202
    await _drain(app)
    assert (await _count(db, Parent), await _count(db, ParentSession)) == (0, 0)
    guess = await _confirm(call, app, clock, {"token": "A" * 43, "password": GOOD_PW, "account_name": "Lan"})
    _assert_problem(guess, 400, "signup_link_invalid")
    assert await _count(db, Parent) == 0
    (mail,) = mailer.sent
    assert mail.to == "victim@example.test"  # the link went to the victim's own mailbox
