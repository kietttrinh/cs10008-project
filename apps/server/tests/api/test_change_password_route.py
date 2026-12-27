"""``POST /auth/change-password`` over HTTP (spec T-114 §2, §3.1).

Owner: SV-Server · Task: T-114
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from argon2 import PasswordHasher
from ogk_server.application.mail_jobs import MailOutbox
from ogk_server.application.ports import EncryptedColumn
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.presession import LOGIN
from ogk_server.infra.db import Database
from ogk_server.infra.mail import FakeMailSender
from ogk_server.infra.models import AuditLog, Parent
from sqlalchemy import select, update
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock

    Call = Callable[..., Awaitable[httpx.Response]]
    Post = Callable[..., Awaitable[httpx.Response]]

ROUTE = "/api/v1/auth/change-password"
SESSION = "/api/v1/auth/session"
EMAIL = "lan@ogk.example"
OLD_PW = "the old phrase here"  # test-only
NEW_PW = "a brand new phrase"  # test-only
WRONG_PW = "not the right one"  # test-only
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


def _body(current: Any = OLD_PW, new: Any = NEW_PW) -> dict[str, Any]:
    return {"current_password": current, "new_password": new}


@pytest.fixture(autouse=True)
async def pid(app: FastAPI, db: Database, family: Family) -> uuid.UUID:
    app.state.passwords = PasswordService(CHEAP)
    values = {
        "email_enc": app.state.field_cipher.encrypt(EncryptedColumn.PARENT_EMAIL, family.parent_id, EMAIL),
        "email_hash": app.state.email_hasher.hash(EMAIL),
        "pw_hash": CHEAP.hash(OLD_PW),
    }
    async with db.sessions() as session, session.begin():
        await session.execute(update(Parent).values(**values))
    return family.parent_id


@pytest.fixture
async def login(open_session: Any, pid: uuid.UUID) -> Any:
    return await open_session(pid)


@pytest.fixture
def post(call: Call, login: Any) -> Post:
    async def _post(body: Any, **headers: Any) -> httpx.Response:
        return await call("POST", ROUTE, json=body, headers=login.headers(**headers))

    return _post


def _problem(response: httpx.Response, status: int, code: str) -> None:
    assert (response.status_code, response.json()["code"]) == (status, code), response.text


async def _log_in(call: Call, app: FastAPI, password: str) -> int:
    cookie, token = app.state.presession.issue(LOGIN)
    headers = {"Cookie": f"__Host-ogk_pre={cookie}", "X-CSRF-Token": token, "Origin": app.state.public_origin}
    body = {"email": EMAIL, "password": password}
    return (await call("POST", "/api/v1/auth/login", json=body, headers=headers)).status_code


async def test_f5_change_password_route_changes_it_and_keeps_this_session(
    app: FastAPI, call: Call, post: Post, login: Any, open_session: Any, pid: uuid.UUID, db: Database
) -> None:
    mailer = FakeMailSender()
    app.state.notice_outbox = MailOutbox(mailer)
    other = await open_session(pid)
    with capture_logs() as logs:
        response = await post(_body())
    assert (response.status_code, response.content) == (204, b"")
    assert response.headers["cache-control"] == "no-store"
    assert "set-cookie" not in response.headers
    assert (await call("GET", SESSION, headers=login.headers())).status_code == 200
    assert (await call("GET", SESSION, headers=other.headers())).status_code == 401
    assert await _log_in(call, app, OLD_PW) == 401
    assert await _log_in(call, app, NEW_PW) == 200
    await app.state.notice_outbox.drain()
    assert [(m.to, m.purpose) for m in mailer.sent] == [(EMAIL, "password_changed")]
    async with db.sessions() as s:
        (row,) = await s.scalars(select(AuditLog))
    assert row.action == "account.password_changed" and row.ip is not None
    assert not any(secret in str(logs) for secret in (OLD_PW, NEW_PW, EMAIL))


async def test_f5_change_password_route_works_without_smtp(app: FastAPI, post: Post) -> None:
    assert app.state.notice_outbox is None
    assert (await post(_body())).status_code == 204


async def test_f5_change_password_route_wrong_current_then_locked(post: Post) -> None:
    for _ in range(4):
        _problem(await post(_body(current=WRONG_PW)), 403, "wrong_password")
    fifth = await post(_body(current=WRONG_PW))
    _problem(fifth, 423, "account_locked")
    assert int(fifth.headers["retry-after"]) > 0
    _problem(await post(_body()), 423, "account_locked")


@pytest.mark.parametrize(
    ("new", "code"),
    [("short", "password_length"), ("x" * 129, "password_length"), (EMAIL.upper(), "password_same")],
)
async def test_f5_change_password_route_rules(post: Post, new: str, code: str) -> None:
    response = await post(_body(new=new))
    _problem(response, 422, code)
    assert new not in response.text


async def test_f5_change_password_route_keeps_spaces(app: FastAPI, call: Call, post: Post) -> None:
    assert (await post(_body(new=f"  {NEW_PW} "))).status_code == 204
    assert await _log_in(call, app, NEW_PW) == 401
    assert await _log_in(call, app, f"  {NEW_PW} ") == 200


@pytest.mark.parametrize(
    "body",
    [
        {"new_password": NEW_PW},
        {"current_password": OLD_PW},
        {**_body(), "code": "123456"},
        _body(current=""),
        _body(current="x" * 129),
        _body(new=1234567890),
        _body(new="x" * 1025),
    ],
)
async def test_f5_change_password_route_bad_body(post: Post, body: dict[str, Any]) -> None:
    response = await post(body)
    _problem(response, 422, "invalid_request")
    assert OLD_PW not in response.text and NEW_PW not in response.text


async def test_f5_change_password_route_needs_a_session_and_csrf(call: Call, post: Post) -> None:
    _problem(await call("POST", ROUTE, json=_body()), 401, "not_authenticated")
    _problem(await post(_body(), csrf=None), 403, "csrf_failed")
    _problem(await post(_body(), csrf="wrong"), 403, "csrf_failed")
    _problem(await post(_body(), origin="https://evil.example"), 403, "csrf_failed")


async def test_f5_change_password_route_when_argon2_is_busy(
    app: FastAPI, post: Post, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app.state.passwords, "busy", lambda: True)
    response = await post(_body())
    _problem(response, 503, "server_busy")
    assert "retry-after" in response.headers


async def test_f5_change_password_mail_is_limited_per_account(
    app: FastAPI, call: Call, open_session: Any, pid: uuid.UUID, clock: FixedClock
) -> None:
    """Ten attempts an hour per account, whatever the session: the notice has no other quota."""
    mailer = FakeMailSender()
    app.state.notice_outbox = MailOutbox(mailer)
    login, current = await open_session(pid), OLD_PW
    for i in range(10):
        new = f"{NEW_PW} {i}"
        assert (await call("POST", ROUTE, json=_body(current, new), headers=login.headers())).status_code == 204
        login, current = await open_session(pid), new
    refused = await call("POST", ROUTE, json=_body(current, NEW_PW), headers=login.headers())
    _problem(refused, 429, "rate_limited")
    assert int(refused.headers["retry-after"]) == 360
    await app.state.notice_outbox.drain()
    assert len(mailer.sent) == 10
    clock.advance(timedelta(minutes=6))
    assert (await call("POST", ROUTE, json=_body(current, NEW_PW), headers=login.headers())).status_code == 204


async def test_f5_change_password_drops_a_pending_totp_setup(call: Call, post: Post, login: Any) -> None:
    """A setup started with the old password cannot be finished after the change."""
    setup = await call("POST", "/api/v1/auth/totp/setup", json={"password": OLD_PW}, headers=login.headers())
    assert setup.status_code == 200
    assert (await post(_body())).status_code == 204
    enable = await call("POST", "/api/v1/auth/totp/enable", json={"code": "123456"}, headers=login.headers())
    _problem(enable, 409, "totp_setup_expired")
