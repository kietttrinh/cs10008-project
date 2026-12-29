"""Parent login over HTTP: ``GET /login``, ``POST /auth/login``, ``GET /auth/session``, ``POST /auth/logout``.

Spec T-050 §2: status codes, problem+json bodies, ``Set-Cookie`` attributes, login CSRF (pre-session
token + ``Origin``), the login bucket before the body, enumeration resistance.

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from argon2 import PasswordHasher
from ogk_server.api.problems import PROBLEM_JSON
from ogk_server.application.ports import EncryptedColumn
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.sessions import hash_session_id
from ogk_server.infra.db import Database
from ogk_server.infra.models import Parent, ParentSession
from sqlalchemy import func, select, update
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Seed
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock

    Call = Callable[..., Awaitable[httpx.Response]]

PARENT_IP = "198.51.100.30"
PUBLIC_ORIGIN = "https://ogk.test"  # OGK_PUBLIC_ORIGIN of the test app (tests/api/conftest.py)
EMAIL = "lan@ogk.example"
RIGHT_PW = "correct horse battery staple"  # test-only
WRONG_PW = "not the right one"  # test-only
SID_COOKIE = re.compile(r"^__Host-ogk_sid=([A-Za-z0-9_-]{43}); Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200$")
OLD_EXPIRED = "ogk_sid=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"  # the name before T-124
PRE_COOKIE = re.compile(r"^__Host-ogk_pre=([A-Za-z0-9_-]+); Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=3600$")
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)  # the real parameters are slow


@pytest.fixture(autouse=True)
def cheap_argon2(app: FastAPI) -> None:
    app.state.passwords = PasswordService(CHEAP)


@pytest.fixture
async def account(app: FastAPI, db: Database) -> Parent:
    """Lan's account, created as T-085 will: HMAC email hash, Argon2id hash, AES-GCM email and name."""
    pid, cipher = uuid.uuid4(), app.state.field_cipher
    async with db.sessions() as session, session.begin():
        parent = Parent(
            id=pid,
            email_enc=cipher.encrypt(EncryptedColumn.PARENT_EMAIL, pid, EMAIL),
            email_hash=app.state.email_hasher.hash(EMAIL),
            pw_hash=CHEAP.hash(RIGHT_PW),
            account_name_enc=cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, pid, "Mẹ Lan"),
        )
        session.add(parent)
    return parent


_CSRF_META = re.compile(r'<meta\s+name="csrf-token"\s+content="([^"]+)"')


async def _login_page(call: Call, peer: str = PARENT_IP) -> tuple[str, str]:
    """``GET /login`` → (pre-session cookie value, token)."""
    page = await call("GET", "/login", peer=peer)
    assert page.status_code == 200, page.text
    match = PRE_COOKIE.fullmatch(page.headers["set-cookie"])
    assert match, page.headers["set-cookie"]
    meta = _CSRF_META.search(page.text)
    assert meta, page.text
    return match.group(1), meta.group(1)


async def _login(
    call: Call,
    email: str = EMAIL,
    secret: str = RIGHT_PW,
    *,
    peer: str = PARENT_IP,
    origin: str | None = PUBLIC_ORIGIN,
    token: str | None = "page",
    extra_cookie: str = "",
    body: dict[str, Any] | None = None,
) -> httpx.Response:
    pre, page_token = await _login_page(call, peer)
    headers = {"Cookie": f"__Host-ogk_pre={pre}{extra_cookie}"}
    if origin is not None:
        headers["Origin"] = origin
    if token is not None:
        headers["X-CSRF-Token"] = page_token if token == "page" else token
    sent = body if body is not None else {"email": email, "password": secret}
    return await call("POST", "/api/v1/auth/login", json=sent, headers=headers, peer=peer)


def _sid(response: httpx.Response) -> str:
    matches = [m for c in response.headers.get_list("set-cookie") if (m := SID_COOKIE.fullmatch(c))]
    assert len(matches) == 1, response.headers.get_list("set-cookie")
    return matches[0].group(1)


def _sets_session(response: httpx.Response) -> bool:
    return any(c.startswith("__Host-ogk_sid=") for c in response.headers.get_list("set-cookie"))


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json()["code"] == code


async def _sessions(db: Database) -> list[ParentSession]:
    async with db.sessions() as session:
        return list(await session.scalars(select(ParentSession)))


# --- GET /login --------------------------------------------------------------------------------


async def test_f5_login_page_sets_the_presession_cookie_and_token(call: Call) -> None:
    pre, token = await _login_page(call)
    assert len(pre) == 43 and token.count(".") == 1


async def test_f5_login_page_answers_the_login_view_model(call: Call) -> None:
    page = await call("GET", "/login")
    assert page.status_code == 200
    assert "text/html" in page.headers["content-type"]
    assert page.headers["cache-control"] == "no-store"
    assert _CSRF_META.search(page.text) is not None
    assert 'action="/api/v1/auth/login"' in page.text
    assert 'name="totp_code"' not in page.text  # T-099


# --- POST /auth/login: success ----------------------------------------------------------------


async def test_f5_login_succeeds_with_a_session_cookie(
    call: Call, account: Parent, db: Database, clock: FixedClock
) -> None:
    response = await _login(call)
    assert response.status_code == 200, response.text
    assert response.json() == {}
    sid = _sid(response)
    cleared = "__Host-ogk_pre=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
    assert cleared in response.headers.get_list("set-cookie")
    assert OLD_EXPIRED in response.headers.get_list("set-cookie")
    (row,) = await _sessions(db)
    assert row.id_hash == hashlib.sha256(sid.encode()).hexdigest()  # only the hash is stored
    assert row.expires_at == clock.wall() + timedelta(hours=12)
    assert row.parent_id == account.id


async def test_f5_email_is_normalised_before_lookup(call: Call, account: Parent) -> None:
    assert (await _login(call, email="  LAN@OGK.Example ")).status_code == 200


async def test_f5_login_issues_a_new_session_id(call: Call, account: Parent) -> None:
    """Session fixation: a cookie the browser already had is never adopted."""
    response = await _login(call, extra_cookie="; __Host-ogk_sid=attacker-chosen-id")
    assert _sid(response) != "attacker-chosen-id"


async def test_f5_session_endpoint_gives_name_locale_and_csrf_token(call: Call, account: Parent, db: Database) -> None:
    sid = _sid(await _login(call))
    response = await call("GET", "/api/v1/auth/session", headers={"Cookie": f"__Host-ogk_sid={sid}"}, peer=PARENT_IP)
    assert response.status_code == 200, response.text
    (row,) = await _sessions(db)
    assert response.json() == {"account_name": "Mẹ Lan", "locale": "vi", "csrf_token": row.csrf_secret}


async def test_f5_session_decrypts_account_name(call: Call, account: Parent, db: Database) -> None:
    """T-051: the stored name is AES-GCM ciphertext; the dashboard still gets the clear name."""
    async with db.sessions() as session:
        stored = await session.scalar(select(Parent.account_name_enc).where(Parent.id == account.id))
    assert stored is not None and "Mẹ" not in stored
    sid = _sid(await _login(call))
    response = await call("GET", "/api/v1/auth/session", headers={"Cookie": f"__Host-ogk_sid={sid}"}, peer=PARENT_IP)
    assert response.json()["account_name"] == "Mẹ Lan"


async def test_f5_tampered_field_is_500_not_fallback(call: Call, account: Parent, db: Database, seed: Seed) -> None:
    """A name moved from another parent's row (or edited by hand) never shows: 500, column-only log."""
    other = await seed()
    async with db.sessions() as session, session.begin():
        foreign = await session.scalar(select(Parent.account_name_enc).where(Parent.id == other.parent_id))
        await session.execute(update(Parent).where(Parent.id == account.id).values(account_name_enc=foreign))
    sid = _sid(await _login(call))
    with capture_logs() as logs:
        response = await call(
            "GET", "/api/v1/auth/session", headers={"Cookie": f"__Host-ogk_sid={sid}"}, peer=PARENT_IP
        )
    _assert_problem(response, 500, "internal_error")
    assert set(response.json()) == {"type", "title", "status", "code"}  # no stored text, no detail
    failed = [entry for entry in logs if entry["event"] == "field_decrypt_failed"]
    assert failed == [{"event": "field_decrypt_failed", "code": "parent:account_name_enc", "log_level": "error"}]


async def test_f5_old_cookie_name_is_not_a_session(call: Call, account: Parent) -> None:
    """A live session id under the name anyone could plant (T-124): API and page both treat it as signed out."""
    old = {"Cookie": f"ogk_sid={_sid(await _login(call))}"}
    _assert_problem(await call("GET", "/api/v1/auth/session", headers=old, peer=PARENT_IP), 401, "not_authenticated")
    page = await call("GET", "/", headers={**old, "Accept": "text/html"}, peer=PARENT_IP)
    assert (page.status_code, page.headers["location"].split("?")[0]) == (303, "/login")


async def test_f5_session_endpoint_without_cookie_is_401(call: Call) -> None:
    _assert_problem(await call("GET", "/api/v1/auth/session"), 401, "not_authenticated")


async def test_f5_logout_kills_the_session_server_side(call: Call, account: Parent, db: Database) -> None:
    sid = _sid(await _login(call))
    (row,) = await _sessions(db)
    headers = {"Cookie": f"__Host-ogk_sid={sid}", "Origin": PUBLIC_ORIGIN, "X-CSRF-Token": row.csrf_secret}
    response = await call("POST", "/api/v1/auth/logout", headers=headers, peer=PARENT_IP)
    assert response.status_code == 204
    assert response.headers.get_list("set-cookie") == [
        "__Host-ogk_sid=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        OLD_EXPIRED,
    ]
    assert await _sessions(db) == []
    replay = await call("GET", "/api/v1/auth/session", headers={"Cookie": f"__Host-ogk_sid={sid}"}, peer=PARENT_IP)
    _assert_problem(replay, 401, "not_authenticated")


async def test_f5_logout_needs_csrf(call: Call, account: Parent, db: Database) -> None:
    sid = _sid(await _login(call))
    headers = {"Cookie": f"__Host-ogk_sid={sid}", "Origin": PUBLIC_ORIGIN}
    _assert_problem(await call("POST", "/api/v1/auth/logout", headers=headers, peer=PARENT_IP), 403, "csrf_failed")
    assert len(await _sessions(db)) == 1


# --- POST /auth/login: refusals ----------------------------------------------------------------


async def test_f5_unknown_email_and_wrong_password_look_the_same(call: Call, account: Parent, db: Database) -> None:
    wrong = await _login(call, secret=WRONG_PW)
    unknown = await _login(call, email="nobody@ogk.example")
    for response in (wrong, unknown):
        _assert_problem(response, 401, "invalid_credentials")
        assert not _sets_session(response)
    assert wrong.json() == unknown.json()
    assert await _sessions(db) == []


async def test_f5_lockout_after_5_failures_even_with_right_password(
    call: Call, account: Parent, clock: FixedClock
) -> None:
    for _ in range(4):
        _assert_problem(await _login(call, secret=WRONG_PW), 401, "invalid_credentials")
    _assert_problem(await _login(call, secret=WRONG_PW), 423, "account_locked")  # the 5th failure sets the lock
    locked = await _login(call)
    _assert_problem(locked, 423, "account_locked")
    assert 1 <= int(locked.headers["Retry-After"]) <= 15 * 60
    assert not _sets_session(locked)
    clock.advance(timedelta(minutes=15))
    assert (await _login(call)).status_code == 200


async def test_f5_unknown_email_locks_like_a_real_one(call: Call) -> None:
    for _ in range(4):
        _assert_problem(await _login(call, email="nobody@ogk.example"), 401, "invalid_credentials")
    _assert_problem(await _login(call, email="nobody@ogk.example"), 423, "account_locked")  # 5th sets the lock
    locked = await _login(call, email="nobody@ogk.example")
    _assert_problem(locked, 423, "account_locked")
    assert int(locked.headers["Retry-After"]) >= 1


async def test_f5_admin_role_row_cannot_log_in(call: Call, account: Parent, db: Database) -> None:
    async with db.sessions() as session, session.begin():
        await session.execute(update(Parent).where(Parent.id == account.id).values(role="admin"))
    _assert_problem(await _login(call), 401, "invalid_credentials")


@pytest.mark.parametrize("origin", ["https://evil.example", "null", None])
async def test_f5_cross_origin_login_is_403(call: Call, account: Parent, db: Database, origin: str | None) -> None:
    """Login CSRF: a foreign page must not log the victim into the attacker's account."""
    _assert_problem(await _login(call, origin=origin), 403, "csrf_failed")
    assert await _sessions(db) == []


@pytest.mark.parametrize("token", [None, "", "AAAAAAAAAAA.BBBB", "not-a-token"])
async def test_f5_login_without_presession_token_is_403(
    call: Call, account: Parent, db: Database, token: str | None
) -> None:
    _assert_problem(await _login(call, token=token), 403, "csrf_failed")
    assert await _sessions(db) == []


async def test_f5_presession_token_expires_after_an_hour(call: Call, account: Parent, clock: FixedClock) -> None:
    pre, token = await _login_page(call)
    clock.advance(timedelta(hours=1, seconds=1))
    headers = {"Cookie": f"__Host-ogk_pre={pre}", "Origin": PUBLIC_ORIGIN, "X-CSRF-Token": token}
    body = {"email": EMAIL, "password": RIGHT_PW}
    response = await call("POST", "/api/v1/auth/login", json=body, headers=headers, peer=PARENT_IP)
    _assert_problem(response, 403, "csrf_failed")


@pytest.mark.parametrize(
    "body",
    [
        {"email": EMAIL},
        {"email": EMAIL, "password": RIGHT_PW, "remember": True},
        {"email": "no-at-sign", "password": RIGHT_PW},
        {"email": "a@b", "password": ""},
        {"email": EMAIL, "password": "x" * 129},
        {"email": "x" * 250 + "@ogk.example", "password": RIGHT_PW},
        {"email": 5, "password": RIGHT_PW},
    ],
)
async def test_f5_bad_login_input_is_422_without_echo(call: Call, body: dict[str, Any]) -> None:
    response = await _login(call, body=body)
    _assert_problem(response, 422, "invalid_request")
    assert RIGHT_PW not in response.text and "no-at-sign" not in response.text


async def test_f5_login_rate_limited_after_10_per_minute(call: Call) -> None:
    """Counted before the body is read: unparsable bodies use up the bucket too (04 §5.2)."""
    for _ in range(10):
        response = await call("POST", "/api/v1/auth/login", content=b"{not json", peer="198.51.100.31")
        assert response.status_code == 403  # no pre-session token: refused before the body is parsed
    limited = await call("POST", "/api/v1/auth/login", content=b"{not json", peer="198.51.100.31")
    _assert_problem(limited, 429, "rate_limited")
    assert int(limited.headers["Retry-After"]) >= 1


async def test_f5_login_bucket_is_separate_from_the_parent_api_bucket(call: Call) -> None:
    for _ in range(11):
        await call("POST", "/api/v1/auth/login", json={}, peer=PARENT_IP)
    assert (await call("GET", "/api/v1/auth/session", peer=PARENT_IP)).status_code == 401  # not 429


async def test_f5_rehash_on_login_when_parameters_are_weaker(
    call: Call, app: FastAPI, account: Parent, db: Database
) -> None:
    app.state.passwords = PasswordService(PasswordHasher(time_cost=2, memory_cost=16, parallelism=1))
    assert (await _login(call)).status_code == 200
    async with db.sessions() as session:
        stored = await session.scalar(select(Parent.pw_hash).where(Parent.id == account.id))
    assert stored is not None and "t=2" in stored and "m=16" in stored


async def test_f5_no_secret_or_email_in_logs(call: Call, account: Parent) -> None:
    with capture_logs() as events:
        sid = _sid(await _login(call))
        await _login(call, secret=WRONG_PW)
    text = repr(events)
    for secret in (EMAIL, RIGHT_PW, WRONG_PW, sid, hash_session_id(sid)):
        assert secret not in text


async def test_f5_expired_sessions_are_deleted_at_login(
    call: Call, account: Parent, db: Database, clock: FixedClock
) -> None:
    await _login(call)
    clock.advance(timedelta(hours=13))
    await _login(call)
    async with db.sessions() as session:
        assert await session.scalar(select(func.count()).select_from(ParentSession)) == 1


async def test_f5_no_plaintext_secrets_in_db(call: Call, app: FastAPI, account: Parent, db: Database) -> None:
    """A leaked database holds no password, no session id, and no email or name in clear text (T-051)."""
    sid = _sid(await _login(call))
    async with db.sessions() as session:
        parent = await session.get(Parent, account.id)
        rows = list(await session.scalars(select(ParentSession)))
    assert parent is not None
    assert parent.pw_hash.startswith("$argon2id$") and RIGHT_PW not in parent.pw_hash
    assert parent.email_hash == app.state.email_hasher.hash(EMAIL)  # keyed HMAC, not a plain SHA-256
    assert parent.email_hash != hashlib.sha256(EMAIL.encode()).hexdigest()
    assert EMAIL not in parent.email_enc and "Mẹ" not in parent.account_name_enc  # AES-256-GCM (T-051)
    assert [r.id_hash for r in rows] == [hash_session_id(sid)] and sid not in repr([r.id_hash for r in rows])
