"""Two-step login over HTTP: ``/auth/login`` → ``GET /login`` → ``/auth/login/code`` (spec T-099 §2.2).

Owner: SV-Server · Task: T-099, T-112
"""

from __future__ import annotations

import re
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pyotp
import pytest
from argon2 import PasswordHasher
from ogk_server.application.ports import EncryptedColumn
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.presession import LOGIN, LOGIN_CODE, PRE_COOKIE
from ogk_server.infra.account_repos import SqlSessionRepo
from ogk_server.infra.db import Database
from ogk_server.infra.models import Parent
from ogk_server.infra.rate_limit import TokenBucketLimiter
from sqlalchemy import update
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock

    Call = Callable[..., Awaitable[httpx.Response]]

EMAIL = "lan@ogk.example"
RIGHT_PW = "correct horse battery staple"  # test-only
SECRET = pyotp.random_base32(32)
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
MFA_SET = re.compile(r"__Host-ogk_mfa=([\w-]{43}); Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=300")
SID_SET = re.compile(r"__Host-ogk_sid=([\w-]{43}); Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200")


@pytest.fixture(autouse=True)
async def account(app: FastAPI, db: Database, family: Family, clock: FixedClock) -> uuid.UUID:
    app.state.passwords = PasswordService(CHEAP)
    pid = family.parent_id
    values = {
        "email_hash": app.state.email_hasher.hash(EMAIL),
        "pw_hash": CHEAP.hash(RIGHT_PW),
        "totp_secret_enc": app.state.field_cipher.encrypt(EncryptedColumn.PARENT_TOTP, pid, SECRET),
        "totp_enabled_at": clock.wall(),
    }
    async with db.sessions() as session, session.begin():
        await session.execute(update(Parent).where(Parent.id == pid).values(**values))
    return pid


def _code(clock: FixedClock) -> str:
    return pyotp.TOTP(SECRET).at(clock.wall())


def _form(app: FastAPI, purpose: str, ticket: str | None = None) -> dict[str, str]:
    cookie, token = app.state.presession.issue(purpose)
    cookies = f"{PRE_COOKIE}={cookie}" + (f"; __Host-ogk_mfa={ticket}" if ticket else "")
    return {"Cookie": cookies, "X-CSRF-Token": token, "Origin": "https://ogk.test"}


async def _password_step(call: Call, app: FastAPI) -> str:
    response = await call(
        "POST", "/api/v1/auth/login", json={"email": EMAIL, "password": RIGHT_PW}, headers=_form(app, LOGIN)
    )
    assert (response.status_code, response.json()) == (200, {"mfa_required": True}), response.text
    assert response.headers["cache-control"] == "no-store"
    match = MFA_SET.fullmatch(response.headers["set-cookie"])  # the only cookie: no ogk_sid
    assert match, response.headers["set-cookie"]
    return match.group(1)


async def _code_step(call: Call, app: FastAPI, ticket: str | None, code: Any, **headers: str) -> httpx.Response:
    return await call(
        "POST", "/api/v1/auth/login/code", json={"code": code}, headers={**_form(app, LOGIN_CODE, ticket), **headers}
    )


def _problem(response: httpx.Response, status: int, code: str) -> None:
    assert (response.status_code, response.json()["code"]) == (status, code), response.text


async def test_f5_two_step_login_end_to_end(call: Call, app: FastAPI, clock: FixedClock) -> None:
    ticket = await _password_step(call, app)
    _problem(
        await call("GET", "/api/v1/auth/session", headers={"Cookie": f"__Host-ogk_sid={ticket}"}),
        401,
        "not_authenticated",
    )
    with capture_logs() as logs:
        response = await _code_step(call, app, ticket, _code(clock))
    assert (response.status_code, response.json()) == (200, {})
    sid, pre, old, mfa = response.headers.get_list("set-cookie")
    match = SID_SET.fullmatch(sid)
    assert match and match.group(1) != ticket
    assert old.startswith("ogk_sid=;")
    assert pre.startswith("__Host-ogk_pre=;") and mfa.startswith("__Host-ogk_mfa=;")
    session = await call("GET", "/api/v1/auth/session", headers={"Cookie": f"__Host-ogk_sid={match.group(1)}"})
    assert session.status_code == 200
    assert _code(clock) not in str(logs) and ticket not in str(logs)
    _problem(await _code_step(call, app, ticket, _code(clock)), 401, "mfa_session_expired")


async def test_f5_login_with_junk_mfa_cookie_is_rate_limited(
    call: Call, app: FastAPI, clock: FixedClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    app.state.parent_ip_limiter = TokenBucketLimiter(2, 60, clock)
    lookups = 0
    real = SqlSessionRepo.get_pending

    async def counted(self: SqlSessionRepo, *args: Any) -> Any:
        nonlocal lookups
        lookups += 1
        return await real(self, *args)

    monkeypatch.setattr(SqlSessionRepo, "get_pending", counted)
    junk = {"Cookie": "__Host-ogk_mfa=junk"}
    assert [(await call("GET", "/login", headers=junk)).status_code for _ in range(2)] == [200, 200]
    refused = await call("GET", "/login", headers=junk)
    assert refused.status_code == 429 and int(refused.headers["retry-after"]) > 0
    assert lookups == 2  # refused before the database


@pytest.mark.parametrize(
    ("path", "cookie", "taken"),
    [
        ("/login", "", 0),
        ("/login", "__Host-ogk_mfa=junk", 1),
        ("/login", "__Host-ogk_sid=junk", 1),
        ("/login", "__Host-ogk_sid=junk; __Host-ogk_mfa=junk", 1),
        ("/login?restart=1", "__Host-ogk_mfa=junk", 0),
    ],
)
async def test_f5_login_takes_one_token_per_lookup(
    call: Call, app: FastAPI, clock: FixedClock, path: str, cookie: str, taken: int
) -> None:
    app.state.parent_ip_limiter = TokenBucketLimiter(1, 60, clock)
    headers = {"Cookie": cookie} if cookie else {}
    assert (await call("GET", path, headers=headers)).status_code == 200
    assert (await call("GET", path, headers=headers)).status_code == (429 if taken else 200)


async def test_f5_wrong_codes_then_423(call: Call, app: FastAPI, clock: FixedClock) -> None:
    ticket = await _password_step(call, app)
    for _ in range(4):
        _problem(await _code_step(call, app, ticket, "0000-0000-0000-0000"), 401, "mfa_code_invalid")
    locked = await _code_step(call, app, ticket, "0000-0000-0000-0000")
    _problem(locked, 423, "account_locked")
    assert locked.headers["retry-after"] == "900"


async def test_f5_code_step_without_or_past_its_ticket(call: Call, app: FastAPI, clock: FixedClock) -> None:
    _problem(await _code_step(call, app, None, _code(clock)), 401, "mfa_session_expired")
    ticket = await _password_step(call, app)
    clock.advance(timedelta(minutes=5))
    _problem(await _code_step(call, app, ticket, _code(clock)), 401, "mfa_session_expired")


@pytest.mark.parametrize("code", ["", "12345", "1234567", "7K2M-Q9XD-4RTA-W8HU", "1" * 65, 123456, None])
async def test_f5_malformed_code_is_422_and_not_counted(call: Call, app: FastAPI, code: Any) -> None:
    ticket = await _password_step(call, app)
    _problem(await _code_step(call, app, ticket, code), 422, "invalid_request")


async def test_f5_code_step_needs_origin_and_its_own_form_token(call: Call, app: FastAPI, clock: FixedClock) -> None:
    ticket = await _password_step(call, app)
    _problem(await _code_step(call, app, ticket, _code(clock), Origin="https://evil.example"), 403, "csrf_failed")
    login_form = _form(app, LOGIN, ticket)
    body = {"code": _code(clock)}
    _problem(await call("POST", "/api/v1/auth/login/code", json=body, headers=login_form), 403, "csrf_failed")


async def test_f5_code_step_shares_the_login_bucket(call: Call, app: FastAPI) -> None:
    statuses = [(await _code_step(call, app, None, "123456")).status_code for _ in range(11)]
    assert statuses == [401] * 10 + [429]


async def test_f5_login_page_asks_for_the_code_only_while_a_step_waits(
    call: Call, app: FastAPI, clock: FixedClock
) -> None:
    async def page(path: str, cookie: str) -> tuple[bool, str]:
        response = await call("GET", path, headers={"Cookie": f"__Host-ogk_mfa={cookie}"})
        assert response.status_code == 200
        action = re.search(r'action="(/api/v1/auth/[^"]+)"', response.text)
        assert action
        return 'name="code"' in response.text, action.group(1)

    password, code = (False, "/api/v1/auth/login"), (True, "/api/v1/auth/login/code")
    assert await page("/login", "unknown") == password
    ticket = await _password_step(call, app)
    assert await page("/login", ticket) == code
    assert await page("/login?restart=1", ticket) == password
    clock.advance(timedelta(minutes=5))
    assert await page("/login", ticket) == password


async def test_f5_login_page_token_opens_the_code_step(call: Call, app: FastAPI, clock: FixedClock) -> None:
    ticket = await _password_step(call, app)
    page = await call("GET", "/login", headers={"Cookie": f"__Host-ogk_mfa={ticket}"})
    pre = page.headers["set-cookie"].split(";")[0]
    token = re.search(r'name="csrf-token"\s+content="([^"]+)"', page.text)
    assert token
    headers = {
        "Cookie": f"{pre}; __Host-ogk_mfa={ticket}",
        "X-CSRF-Token": token.group(1),
        "Origin": "https://ogk.test",
    }
    response = await call("POST", "/api/v1/auth/login/code", json={"code": _code(clock)}, headers=headers)
    assert response.status_code == 200, response.text


async def test_f5_login_page_keeps_next_during_the_code_step(call: Call, app: FastAPI, clock: FixedClock) -> None:
    """The pages of T-104 redirect only a full session: a waiting ticket gets the code form, with ``next``."""
    target = "/children/11111111-1111-1111-1111-111111111111/week"
    ticket = await _password_step(call, app)
    waiting = await call(
        "GET", f"/login?next={target}", headers={"Cookie": f"__Host-ogk_mfa={ticket}; __Host-ogk_sid={ticket}"}
    )
    assert waiting.status_code == 200
    assert 'action="/api/v1/auth/login/code"' in waiting.text and f'data-next-url="{target}"' in waiting.text

    match = SID_SET.fullmatch((await _code_step(call, app, ticket, _code(clock))).headers.get_list("set-cookie")[0])
    assert match
    done = await call("GET", f"/login?next={target}", headers={"Cookie": f"__Host-ogk_sid={match.group(1)}"})
    assert (done.status_code, done.headers["location"]) == (303, target)
