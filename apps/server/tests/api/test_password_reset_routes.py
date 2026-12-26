"""Password reset over HTTP: ``POST /auth/password-reset/request``, ``…/confirm`` and their pages.

Spec T-085 §2.2, §3.12, §3.14, §3.15: the switch (no SMTP → 404), the per-IP buckets before the
body, ``Origin`` + the pre-session token of the form's purpose, traps, the same 202 for a known and
an unknown email, the link always on ``OGK_PUBLIC_ORIGIN``, the confirm end to end (new password
logs in, the old one does not), its 400/422 codes, the audit IP and no secret in the logs.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import re
import uuid
from contextlib import contextmanager
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from argon2 import PasswordHasher
from jinja2 import ChoiceLoader, DictLoader
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.mail_jobs import MailOutbox
from ogk_server.application.ports import EncryptedColumn
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.presession import LOGIN, RESET_CONFIRM, RESET_REQUEST, SIGNUP_REQUEST
from ogk_server.infra.mail import FakeMailSender
from ogk_server.infra.models import AuditLog, Parent, PasswordReset
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.web import routes as web_routes
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterator

    import httpx
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock
    from ogk_server.infra.db import Database
    from ogk_server.settings import Settings

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.50"
PUBLIC_ORIGIN = "https://ogk.test"  # OGK_PUBLIC_ORIGIN of the test app (tests/api/conftest.py)
EMAIL = "lan@ogk.example"
OLD_PW = "the old phrase here"  # test-only
NEW_PW = "a brand new phrase"  # test-only
OTHER_PW = "yet another phrase"  # test-only
SHORT_PW = "short"  # test-only
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
LINK = re.compile(r"https://ogk\.test/reset-password#t=([A-Za-z0-9_-]{43})")
SMTP: dict[str, Any] = {
    "smtp_host": "127.0.0.1",
    "smtp_port": 1025,
    "smtp_security": "none",
    "smtp_from": "no-reply@ogk.example",
    "operator_contact": "help@ogk.example",
}
REQUEST = "/api/v1/auth/password-reset/request"
CONFIRM = "/api/v1/auth/password-reset/confirm"


@pytest.fixture
def mail_settings() -> dict[str, Any]:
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


@pytest.fixture
async def account(app: FastAPI, db: Database) -> uuid.UUID:
    pid, cipher = uuid.uuid4(), app.state.field_cipher
    async with db.sessions() as session, session.begin():
        session.add(
            Parent(
                id=pid,
                email_enc=cipher.encrypt(EncryptedColumn.PARENT_EMAIL, pid, EMAIL),
                email_hash=app.state.email_hasher.hash(EMAIL),
                pw_hash=CHEAP.hash(OLD_PW),
                account_name_enc=cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, pid, "Mẹ Lan"),
                locale="en",
            )
        )
    return pid


async def _drain(app: FastAPI) -> None:
    """Run the queued jobs, then wait for the mails they posted."""
    await app.state.mail_jobs.drain()
    await app.state.mail_outbox.drain()


def _form(app: FastAPI, clock: FixedClock, purpose: str, *, wait: float = 2) -> dict[str, str]:
    cookie, token = app.state.presession.issue(purpose)
    clock.advance(timedelta(seconds=wait))
    return {"Cookie": f"__Host-ogk_pre={cookie}", "X-CSRF-Token": token, "Origin": PUBLIC_ORIGIN}


async def _request(call: Call, app: FastAPI, clock: FixedClock, body: dict[str, Any], **kw: Any) -> httpx.Response:
    headers = {**(kw.pop("headers", None) or _form(app, clock, RESET_REQUEST)), **kw.pop("extra", {})}
    return await call("POST", REQUEST, json=body, headers=headers, peer=kw.pop("peer", PARENT_IP))


async def _confirm(call: Call, app: FastAPI, clock: FixedClock, body: dict[str, Any]) -> httpx.Response:
    return await call("POST", CONFIRM, json=body, headers=_form(app, clock, RESET_CONFIRM), peer=PARENT_IP)


async def _link_token(call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender) -> str:
    assert (await _request(call, app, clock, {"email": EMAIL})).status_code == 202
    await _drain(app)
    match = LINK.search(mailer.sent[-1].body)
    assert match, mailer.sent[-1].body
    return match.group(1)


async def _login(call: Call, app: FastAPI, clock: FixedClock, password: str) -> httpx.Response:
    headers = _form(app, clock, LOGIN, wait=0)
    body = {"email": EMAIL, "password": password}
    return await call("POST", "/api/v1/auth/login", json=body, headers=headers, peer=PARENT_IP)


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def _reset_rows(db: Database) -> int:
    async with db.sessions() as session:
        return int(await session.scalar(select(func.count()).select_from(PasswordReset)) or 0)


# --- request -------------------------------------------------------------------------------------


async def test_f5_reset_request_sends_link(
    call: Call, app: FastAPI, clock: FixedClock, db: Database, mailer: FakeMailSender, account: uuid.UUID
) -> None:
    headers = _form(app, clock, RESET_REQUEST)
    with no_database(app):  # holds the job back, so the checks inside cannot race the worker
        response = await _request(call, app, clock, {"email": "Lan@OGK.example"}, headers=headers)
        assert (response.status_code, response.json()) == (202, {"status": "reset_requested"})
        assert response.headers["cache-control"] == "no-store"
        assert mailer.sent == []  # the handler only queued; the guard proves it wrote no row
    # No row count here: leaving the block queues the job and the worker may already run it.
    await _drain(app)
    (mail,) = mailer.sent
    assert (mail.to, mail.purpose, mail.subject) == (EMAIL, "reset", "OGK: reset your password")
    assert LINK.search(mail.body)
    assert await _reset_rows(db) == 1


async def test_f5_reset_request_unknown_email_is_generic(
    call: Call, app: FastAPI, clock: FixedClock, db: Database, mailer: FakeMailSender, account: uuid.UUID
) -> None:
    response = await _request(call, app, clock, {"email": "nobody@ogk.example"})
    assert (response.status_code, response.json()) == (202, {"status": "reset_requested"})
    await _drain(app)
    assert mailer.sent == [] and await _reset_rows(db) == 0


async def test_f5_reset_link_ignores_host_header(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, account: uuid.UUID
) -> None:
    forged = {"Host": "evil.invalid", "X-Forwarded-Host": "evil.invalid", "X-Forwarded-Proto": "http"}
    assert (await _request(call, app, clock, {"email": EMAIL}, extra=forged)).status_code == 202
    await _drain(app)
    assert LINK.search(mailer.sent[0].body)
    assert "evil.invalid" not in mailer.sent[0].body


@pytest.mark.parametrize(("extra", "wait"), [({"homepage": "x"}, 2), ({}, 1.5)])
async def test_f5_mail_forms_honeypot_and_time_trap(
    call: Call,
    app: FastAPI,
    clock: FixedClock,
    mailer: FakeMailSender,
    account: uuid.UUID,
    extra: dict[str, str],
    wait: float,
) -> None:
    headers = _form(app, clock, RESET_REQUEST, wait=wait)
    response = await _request(call, app, clock, {"email": EMAIL, **extra}, headers=headers)
    assert (response.status_code, response.json()) == (202, {"status": "reset_requested"})
    await _drain(app)
    assert mailer.sent == []


async def test_f5_reset_rate_limited(call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender) -> None:
    for _ in range(5):
        headers = _form(app, clock, RESET_REQUEST, wait=0)
        assert (await _request(call, app, clock, {"email": EMAIL}, headers=headers)).status_code == 202
    limited = await call("POST", REQUEST, content=b"not json", peer=PARENT_IP)
    _assert_problem(limited, 429, "rate_limited")
    assert 1 <= int(limited.headers["Retry-After"]) <= 12


@pytest.mark.parametrize("case", ["no_origin", "foreign_origin", "signup_token"])
async def test_f5_reset_requires_csrf(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, account: uuid.UUID, case: str
) -> None:
    headers = _form(app, clock, SIGNUP_REQUEST if case == "signup_token" else RESET_REQUEST)
    if case == "no_origin":
        del headers["Origin"]
    elif case == "foreign_origin":
        headers["Origin"] = "https://evil.invalid"
    _assert_problem(await _request(call, app, clock, {"email": EMAIL}, headers=headers), 403, "csrf_failed")
    token = await _link_token(call, app, clock, mailer)
    headers = _form(app, clock, RESET_REQUEST)  # a token of the other reset form
    body = {"token": token, "new_password": NEW_PW}
    _assert_problem(await call("POST", CONFIRM, json=body, headers=headers, peer=PARENT_IP), 403, "csrf_failed")


@pytest.mark.parametrize("mail_settings", [{}], ids=["no_smtp"])
async def test_f5_reset_disabled_without_smtp(call: Call, app: FastAPI, clock: FixedClock) -> None:
    assert app.state.mail_enabled is False
    _assert_problem(await _request(call, app, clock, {"email": EMAIL}), 404, "not_found")
    _assert_problem(await _confirm(call, app, clock, {"token": "x", "new_password": NEW_PW}), 404, "not_found")
    assert (await call("GET", "/forgot-password", peer=PARENT_IP)).status_code == 404
    assert (await call("GET", "/reset-password", peer=PARENT_IP)).status_code == 404


# --- confirm -------------------------------------------------------------------------------------


async def test_f5_reset_confirm_replaces_password(
    call: Call, app: FastAPI, clock: FixedClock, db: Database, mailer: FakeMailSender, account: uuid.UUID
) -> None:
    token = await _link_token(call, app, clock, mailer)
    response = await _confirm(call, app, clock, {"token": token, "new_password": NEW_PW})
    assert response.status_code == 200, response.text
    assert response.json() == {"status": "password_changed", "next": "/login"}
    assert response.headers["set-cookie"].startswith("__Host-ogk_pre=;")
    assert "ogk_sid" not in response.headers["set-cookie"]  # no login: the parent proves the new password
    async with db.sessions() as session:
        audit = (await session.scalars(select(AuditLog))).one()
    assert (audit.action, audit.ip, audit.target) == ("parent.password_reset", PARENT_IP, f"parent:{account}")
    await _drain(app)
    assert [m.purpose for m in mailer.sent] == ["reset", "password_changed"]
    assert (await _login(call, app, clock, OLD_PW)).status_code == 401
    assert (await _login(call, app, clock, NEW_PW)).status_code == 200


async def test_f5_reset_token_single_use(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, account: uuid.UUID
) -> None:
    token = await _link_token(call, app, clock, mailer)
    assert (await _confirm(call, app, clock, {"token": token, "new_password": NEW_PW})).status_code == 200
    second = await _confirm(call, app, clock, {"token": token, "new_password": OTHER_PW})
    _assert_problem(second, 400, "reset_link_invalid")


@pytest.mark.parametrize("token", ["", "x" * 43, "!" * 43, "a" * 256])
async def test_f5_reset_bad_token_is_generic(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, token: str
) -> None:
    _assert_problem(
        await _confirm(call, app, clock, {"token": token, "new_password": NEW_PW}), 400, "reset_link_invalid"
    )


async def test_f5_reset_confirm_rejects_weak_password(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, account: uuid.UUID
) -> None:
    token = await _link_token(call, app, clock, mailer)
    _assert_problem(
        await _confirm(call, app, clock, {"token": token, "new_password": SHORT_PW}), 422, "password_length"
    )
    _assert_problem(await _confirm(call, app, clock, {"token": token, "new_password": EMAIL}), 422, "password_same")
    assert (await _confirm(call, app, clock, {"token": token, "new_password": NEW_PW})).status_code == 200


@pytest.mark.parametrize(
    "body", [{"token": "x" * 257, "new_password": NEW_PW}, {"token": "x", "new_password": "p" * 1025}, {"token": "x"}]
)
async def test_f5_reset_confirm_bad_body_is_422(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, body: dict[str, Any]
) -> None:
    assert (await _confirm(call, app, clock, body)).status_code == 422


async def test_f5_reset_confirm_bucket_is_10_per_minute(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender
) -> None:
    body = {"token": "x" * 43, "new_password": NEW_PW}
    for _ in range(10):
        headers = _form(app, clock, RESET_CONFIRM, wait=0)
        assert (await call("POST", CONFIRM, json=body, headers=headers, peer=PARENT_IP)).status_code == 400
    _assert_problem(await call("POST", CONFIRM, content=b"{", peer=PARENT_IP), 429, "rate_limited")


async def test_f5_reset_logs_no_secrets(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, account: uuid.UUID
) -> None:
    with capture_logs() as logs:
        token = await _link_token(call, app, clock, mailer)
        await _confirm(call, app, clock, {"token": token, "new_password": NEW_PW})
        await _drain(app)
    text = repr(logs)
    assert "parent_password_reset" in text
    for secret in (EMAIL, token, NEW_PW, "reset-password#", PARENT_IP):
        assert secret not in text


# --- pages ---------------------------------------------------------------------------------------


@pytest.fixture
def page_templates(monkeypatch: pytest.MonkeyPatch) -> None:
    page = '<meta name="csrf-token" content="{{ csrf_token }}"><p>{{ vm.link_minutes }}</p>'
    stubs = DictLoader({"forgot_password.html": page, "reset_password.html": page})
    monkeypatch.setattr(web_routes.templates.env, "loader", ChoiceLoader([stubs, web_routes.templates.env.loader]))


async def test_f5_reset_pages_are_404_until_their_templates_exist(call: Call, mailer: FakeMailSender) -> None:
    assert (await call("GET", "/forgot-password", peer=PARENT_IP)).status_code == 404
    assert (await call("GET", "/reset-password", peer=PARENT_IP)).status_code == 404


@pytest.mark.parametrize(("path", "purpose"), [("/forgot-password", RESET_REQUEST), ("/reset-password", RESET_CONFIRM)])
async def test_f5_reset_page_issues_its_purpose_token(
    call: Call, app: FastAPI, page_templates: None, path: str, purpose: str
) -> None:
    page = await call("GET", path, peer=PARENT_IP)
    assert page.status_code == 200, page.text
    assert page.headers["cache-control"] == "no-store"
    if path == "/reset-password":
        assert page.headers["referrer-policy"] == "no-referrer"
    assert "<p>5</p>" in page.text
    cookie = page.headers["set-cookie"].split(";")[0].split("=", 1)[1]
    token = re.search(r'content="([^"]+)"', page.text)
    assert token
    assert app.state.presession.verify(purpose, cookie, token.group(1)) is not None


# --- review #145: tests asked for ----------------------------------------------------------------


@contextmanager
def no_database(app: FastAPI) -> Iterator[None]:
    """Any unit of work or session opened inside the block fails the test; jobs are held back."""

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the request handler touched the database")

    jobs = app.state.mail_jobs
    held: list[Any] = []
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(SqlUnitOfWork, "__aenter__", refuse)
        patch.setattr(async_sessionmaker, "__call__", refuse)
        patch.setattr(jobs, "submit", held.append)
        yield
    for job in held:
        jobs.submit(job)


@pytest.mark.parametrize(("email", "mails"), [(EMAIL, 1), ("nobody@ogk.example", 0)], ids=["known", "unknown"])
async def test_reset_request_handler_does_no_database_work(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, account: uuid.UUID, email: str, mails: int
) -> None:
    """Review #145: a known and an unknown email take the same path in the handler (§3.12)."""
    headers = _form(app, clock, RESET_REQUEST)
    with no_database(app):
        response = await _request(call, app, clock, {"email": email}, headers=headers)
    assert (response.status_code, response.json()) == (202, {"status": "reset_requested"})
    await _drain(app)
    assert len(mailer.sent) == mails


async def test_reset_keeps_totp_so_a_password_alone_cannot_log_in(
    call: Call, app: FastAPI, clock: FixedClock, db: Database, mailer: FakeMailSender, account: uuid.UUID
) -> None:
    """Review #145 (§3.11): a reset changes the password only; the second factor still guards the account."""
    secret = app.state.field_cipher.encrypt(EncryptedColumn.PARENT_TOTP, account, "JBSWY3DPEHPK3PXP")
    async with db.sessions() as session, session.begin():
        await session.execute(update(Parent).where(Parent.id == account).values(totp_secret_enc=secret))
    token = await _link_token(call, app, clock, mailer)
    assert (await _confirm(call, app, clock, {"token": token, "new_password": NEW_PW})).status_code == 200
    async with db.sessions() as session:
        assert (await session.get_one(Parent, account)).totp_secret_enc == secret
    response = await _login(call, app, clock, NEW_PW)
    assert (response.status_code, response.json()) == (200, {"mfa_required": True})
    assert "ogk_sid" not in response.headers["set-cookie"]


@pytest.mark.parametrize("password", ["", SHORT_PW, "p" * 129, "p" * 1024])
async def test_every_new_password_length_error_is_422_before_the_token(
    call: Call, app: FastAPI, clock: FixedClock, mailer: FakeMailSender, password: str
) -> None:
    """Review #145 nit: §3.14 step 4 checks the length before the token."""
    _assert_problem(
        await _confirm(call, app, clock, {"token": "bad", "new_password": password}), 422, "password_length"
    )
