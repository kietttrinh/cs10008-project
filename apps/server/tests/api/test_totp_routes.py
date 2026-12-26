"""``/auth/totp/*`` and ``GET /security`` over HTTP (spec T-099 §2.1, §2.3).

Owner: SV-Server · Task: T-099
"""

from __future__ import annotations

import re
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pyotp
import pytest
from argon2 import PasswordHasher
from ogk_server.application.recovery_codes import recovery_code_hash
from ogk_server.auth.passwords import PasswordService
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Parent, ParentSession, RecoveryCode
from sqlalchemy import func, select, update
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import Family
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock

    Call = Callable[..., Awaitable[httpx.Response]]
    Post = Callable[..., Awaitable[httpx.Response]]

RIGHT_PW = "correct horse battery staple"  # test-only
WRONG_PW = "not the right one"  # test-only
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
WRONG_CODE = "0000-0000-0000-0000"


@pytest.fixture(autouse=True)
async def pid(app: FastAPI, db: Database, family: Family) -> uuid.UUID:
    app.state.passwords = PasswordService(CHEAP)
    async with db.sessions() as session, session.begin():
        await session.execute(update(Parent).values(pw_hash=CHEAP.hash(RIGHT_PW)))
    return family.parent_id


@pytest.fixture
async def login(open_session: Any, pid: uuid.UUID) -> Any:
    return await open_session(pid)


@pytest.fixture
def post(call: Call, login: Any) -> Post:
    async def _post(action: str, body: dict[str, Any], who: Any = None, **headers: Any) -> httpx.Response:
        return await call("POST", f"/api/v1/auth/totp/{action}", json=body, headers=(who or login).headers(**headers))

    return _post


def _problem(response: httpx.Response, status: int, code: str) -> None:
    assert (response.status_code, response.json()["code"]) == (status, code), response.text


def _code(secret: str, clock: FixedClock) -> str:
    return pyotp.TOTP(secret).at(clock.wall())


async def _enable(post: Post, clock: FixedClock) -> tuple[str, list[str]]:
    setup = await post("setup", {"password": RIGHT_PW})
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    enabled = await post("enable", {"code": _code(secret, clock)})
    assert enabled.status_code == 200, enabled.text
    clock.advance(timedelta(seconds=30))  # the enabling code is used up
    return secret, enabled.json()["recovery_codes"]


async def _parent(db: Database, pid: uuid.UUID) -> Parent:
    async with db.sessions() as s:
        return await s.get_one(Parent, pid)


async def _audit(db: Database) -> list[tuple[str, str, str, str | None]]:
    async with db.sessions() as s:
        rows = await s.scalars(select(AuditLog).order_by(AuditLog.seq))
        return [(r.action, r.actor_role, r.target, r.ip) for r in rows]


async def test_f5_setup_writes_nothing_and_can_be_scanned(db: Database, post: Post, pid: uuid.UUID) -> None:
    response = await post("setup", {"password": RIGHT_PW})
    body = response.json()
    assert response.headers["cache-control"] == "no-store"
    assert set(body) == {"secret", "otpauth_uri", "qr_path", "qr_size"}
    assert pyotp.parse_uri(body["otpauth_uri"]).secret == body["secret"]
    assert "example" not in body["otpauth_uri"]  # the display name, never the email
    assert re.fullmatch(r"[Mhvz0-9 -]+", body["qr_path"]) and body["qr_size"] > 20
    assert (await _parent(db, pid)).totp_secret_enc is None
    assert await _audit(db) == []


async def test_f5_enable_stores_only_sealed_values_and_ends_other_sessions(
    db: Database, post: Post, clock: FixedClock, pid: uuid.UUID, open_session: Any, call: Call, login: Any
) -> None:
    other = await open_session(pid)
    with capture_logs() as logs:
        secret, codes = await _enable(post, clock)
    parent = await _parent(db, pid)
    assert parent.totp_secret_enc is not None and secret not in parent.totp_secret_enc
    assert len(set(codes)) == 10
    async with db.sessions() as s:
        assert set(await s.scalars(select(RecoveryCode.code_hash))) == {recovery_code_hash(code) for code in codes}
    assert (await call("GET", "/api/v1/auth/session", headers=other.headers())).status_code == 401
    assert (await call("GET", "/api/v1/auth/session", headers=login.headers())).status_code == 200
    ((action, role, target, ip),) = await _audit(db)
    assert (action, role, target) == ("account.totp_enabled", "parent", f"parent:{pid}")
    assert ip is not None
    assert not any(value in str(logs) for value in (secret, *codes))


async def test_f5_enable_refusals(post: Post, clock: FixedClock, db: Database, pid: uuid.UUID) -> None:
    _problem(await post("enable", {"code": "123456"}), 409, "totp_setup_expired")
    secret = (await post("setup", {"password": RIGHT_PW})).json()["secret"]
    _problem(await post("enable", {"code": WRONG_CODE}), 403, "mfa_code_invalid")
    assert (await _parent(db, pid)).totp_failures == 0  # nothing to guess: the parent just saw the secret
    clock.advance(timedelta(minutes=10))
    _problem(await post("enable", {"code": _code(secret, clock)}), 409, "totp_setup_expired")
    await _enable(post, clock)
    _problem(await post("setup", {"password": RIGHT_PW}), 409, "totp_already_enabled")
    _problem(await post("enable", {"code": "123456"}), 409, "totp_already_enabled")


async def test_f5_a_setup_belongs_to_its_session(
    post: Post, clock: FixedClock, open_session: Any, pid: uuid.UUID
) -> None:
    secret = (await post("setup", {"password": RIGHT_PW})).json()["secret"]
    other = await open_session(pid)
    _problem(await post("enable", {"code": _code(secret, clock)}, who=other), 409, "totp_setup_expired")


async def test_f5_wrong_password_counts_like_a_failed_login(post: Post, db: Database, pid: uuid.UUID) -> None:
    for _ in range(4):
        _problem(await post("setup", {"password": WRONG_PW}), 403, "wrong_password")
    assert (await _parent(db, pid)).failed_logins == 4
    _problem(await post("setup", {"password": WRONG_PW}), 423, "account_locked")
    _problem(await post("setup", {"password": RIGHT_PW}), 423, "account_locked")


async def test_f5_right_password_restarts_the_count(post: Post, db: Database, pid: uuid.UUID) -> None:
    for _ in range(4):
        _problem(await post("setup", {"password": WRONG_PW}), 403, "wrong_password")
    assert (await post("setup", {"password": RIGHT_PW})).status_code == 200
    assert (await _parent(db, pid)).failed_logins == 0


async def test_f5_right_password_verified_during_a_burst_is_still_locked_out(
    app: FastAPI, post: Post, db: Database, clock: FixedClock
) -> None:
    class LockedMeanwhile(PasswordService):
        async def verify(self, stored: str, password: str) -> tuple[bool, str | None]:
            result = await super().verify(stored, password)
            async with db.sessions() as session, session.begin():  # parallel wrong guesses set the lock
                await session.execute(update(Parent).values(locked_until=clock.wall() + timedelta(minutes=15)))
            return result

    app.state.passwords = LockedMeanwhile(CHEAP)
    _problem(await post("setup", {"password": RIGHT_PW}), 423, "account_locked")


@pytest.mark.parametrize("kind", ["totp", "recovery"])
async def test_f5_disable_clears_everything(
    db: Database, post: Post, clock: FixedClock, pid: uuid.UUID, open_session: Any, kind: str
) -> None:
    secret, codes = await _enable(post, clock)
    await open_session(pid)
    code = _code(secret, clock) if kind == "totp" else codes[3]
    response = await post("disable", {"password": RIGHT_PW, "code": code})
    assert response.status_code == 204, response.text
    p = await _parent(db, pid)
    assert (p.totp_secret_enc, p.totp_enabled_at, p.totp_last_step, p.totp_failures, p.totp_locked_until) == (
        None,
        None,
        None,
        0,
        None,
    )
    async with db.sessions() as s:
        assert await s.scalar(select(func.count()).select_from(RecoveryCode)) == 0
        assert await s.scalar(select(func.count()).select_from(ParentSession)) == 1
    assert [row[0] for row in await _audit(db)] == ["account.totp_enabled", "account.totp_disabled"]
    _problem(await post("disable", {"password": RIGHT_PW, "code": code}), 409, "totp_not_enabled")


@pytest.mark.parametrize("action", ["disable", "recovery-codes"])
async def test_f5_disable_and_renew_need_both_password_and_code(
    db: Database, post: Post, clock: FixedClock, pid: uuid.UUID, action: str
) -> None:
    secret, _ = await _enable(post, clock)
    right = _code(secret, clock)
    _problem(await post(action, {"password": WRONG_PW, "code": right}), 403, "wrong_password")
    _problem(await post(action, {"password": RIGHT_PW, "code": WRONG_CODE}), 403, "mfa_code_invalid")
    parent = await _parent(db, pid)
    assert (parent.failed_logins, parent.totp_failures) == (0, 1)  # the right password restarted its count
    assert parent.totp_secret_enc is not None
    for body in ({"password": RIGHT_PW}, {"code": right}, {"password": RIGHT_PW, "code": "12"}):
        _problem(await post(action, body), 422, "invalid_request")


async def test_f5_renewed_codes_replace_the_old_ones(db: Database, post: Post, clock: FixedClock) -> None:
    _, old = await _enable(post, clock)
    renewed = await post("recovery-codes", {"password": RIGHT_PW, "code": old[0]})
    assert renewed.headers["cache-control"] == "no-store"
    new = renewed.json()["recovery_codes"]
    assert len(set(new)) == 10 and not set(new) & set(old)
    _problem(await post("recovery-codes", {"password": RIGHT_PW, "code": old[1]}), 403, "mfa_code_invalid")
    assert (await post("recovery-codes", {"password": RIGHT_PW, "code": new[1]})).status_code == 200
    assert [row[0] for row in await _audit(db)][1:] == ["account.recovery_codes_renewed"] * 2


@pytest.mark.parametrize("action", ["setup", "enable", "disable", "recovery-codes"])
async def test_f5_totp_routes_need_a_session_and_csrf(call: Call, post: Post, action: str) -> None:
    body = {"password": RIGHT_PW, "code": "123456"}
    if action == "setup":
        body.pop("code")
    if action == "enable":
        body.pop("password")
    _problem(await call("POST", f"/api/v1/auth/totp/{action}", json=body), 401, "not_authenticated")
    _problem(await post(action, body, csrf=None), 403, "csrf_failed")
    _problem(await post(action, body, origin="https://evil.example"), 403, "csrf_failed")


async def test_f5_security_view_model(call: Call, post: Post, clock: FixedClock, login: Any) -> None:
    async def page() -> str:
        response = await call("GET", "/security?lang=en", headers=login.headers())
        assert (response.status_code, response.headers["cache-control"]) == (200, "no-store")
        return response.text

    off_html = await page()
    assert 'data-security-state="off"' in off_html
    assert "Off. Anyone who knows your password can get in." in off_html
    _, codes = await _enable(post, clock)
    on_html = await page()
    assert 'data-security-state="on"' in on_html
    assert "10 recovery codes left." in on_html
    await post("disable", {"password": WRONG_PW, "code": codes[0]})
    still_on = await page()
    assert "10 recovery codes left." in still_on  # the password is checked before a code is used
    anon = await call("GET", "/security")
    assert anon.status_code == 303
    assert anon.headers["location"] == "/login?next=%2Fsecurity"
