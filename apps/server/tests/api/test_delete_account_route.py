"""``POST /auth/delete-account`` over HTTP, up to the last PC's clean-up (F3.4, F5, spec T-125 §2 A).

Owner: SV-Server · Task: T-125
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pyotp
import pytest
from argon2 import PasswordHasher
from ogk_server.application.mail_jobs import MailOutbox
from ogk_server.application.ports import EncryptedColumn
from ogk_server.application.recovery_codes import recovery_code_hash
from ogk_server.application.retention import ApplyRetention
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.presession import LOGIN
from ogk_server.infra.db import Database
from ogk_server.infra.mail import FakeMailSender
from ogk_server.infra.models import AuditLog, Child, Device, Parent, ParentSession, RecoveryCode, UsageEvent
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import func, select, update
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    import httpx
    from conftest import AddHistory, Family
    from fastapi import FastAPI
    from ogk_server.infra.clock import FixedClock

    Call = Callable[..., Awaitable[httpx.Response]]
    Post = Callable[..., Awaitable[httpx.Response]]

ROUTE = "/api/v1/auth/delete-account"
EMAIL = "lan@ogk.example"
RIGHT_PW = "correct horse battery staple"  # test-only
WRONG_PW = "not the right one"  # test-only
RECOVERY = "ABCD-EFGH-JKMN-PQRS"  # test-only
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


@pytest.fixture(autouse=True)
async def pid(app: FastAPI, db: Database, family: Family) -> uuid.UUID:
    app.state.passwords = PasswordService(CHEAP)
    values = {
        "email_enc": app.state.field_cipher.encrypt(EncryptedColumn.PARENT_EMAIL, family.parent_id, EMAIL),
        "email_hash": app.state.email_hasher.hash(EMAIL),
        "pw_hash": CHEAP.hash(RIGHT_PW),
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


@pytest.fixture
async def totp_secret(app: FastAPI, db: Database, pid: uuid.UUID) -> str:
    secret = pyotp.random_base32()
    sealed = app.state.field_cipher.encrypt(EncryptedColumn.PARENT_TOTP, pid, secret)
    async with db.sessions() as session, session.begin():
        await session.execute(update(Parent).values(totp_secret_enc=sealed, totp_enabled_at=app.state.clock.wall()))
        session.add(RecoveryCode(code_hash=recovery_code_hash(RECOVERY.replace("-", "")), parent_id=pid))
    return secret


def _problem(response: httpx.Response, status: int, code: str) -> None:
    assert (response.status_code, response.json()["code"]) == (status, code), response.text


async def _count(db: Database, model: type) -> int:
    async with db.sessions() as session:
        return await session.scalar(select(func.count()).select_from(model)) or 0


async def _untouched(db: Database) -> None:
    async with db.sessions() as session:
        assert await session.scalar(select(Parent.deletion_requested_at)) is None
    assert (await _count(db, Child), await _count(db, ParentSession), await _count(db, AuditLog)) == (1, 1, 0)


async def _log_in(call: Call, app: FastAPI) -> int:
    cookie, token = app.state.presession.issue(LOGIN)
    headers = {"Cookie": f"__Host-ogk_pre={cookie}", "X-CSRF-Token": token, "Origin": app.state.public_origin}
    body = {"email": EMAIL, "password": RIGHT_PW}
    return (await call("POST", "/api/v1/auth/login", json=body, headers=headers)).status_code


async def test_f3_4_delete_account_closes_and_erases(
    app: FastAPI, call: Call, post: Post, login: Any, db: Database, family: Family, add_history: AddHistory
) -> None:
    mailer = FakeMailSender()
    app.state.notice_outbox = MailOutbox(mailer)
    await add_history(family, at=app.state.clock.wall(), events=3)
    with capture_logs() as logs:
        response = await post({"password": RIGHT_PW})
    assert (response.status_code, response.content) == (202, b"")
    assert response.headers["cache-control"] == "no-store"
    assert "Max-Age=0" in response.headers["set-cookie"]
    assert (await call("GET", "/api/v1/auth/session", headers=login.headers())).status_code == 401
    assert await _log_in(call, app) == 401
    assert (await _count(db, Child), await _count(db, UsageEvent), await _count(db, ParentSession)) == (0, 0, 0)
    async with db.sessions() as session:
        rows = (await session.scalars(select(AuditLog).order_by(AuditLog.seq))).all()
    assert [(r.action, r.actor_role) for r in rows] == [
        ("account.deletion_requested", "parent"), ("account.data_erased", "system"),
    ]  # fmt: skip
    assert rows[0].ip is not None
    await app.state.notice_outbox.drain()
    assert [(m.to, m.purpose) for m in mailer.sent] == [(EMAIL, "account_deleted")]
    assert not any(secret in str(logs) for secret in (RIGHT_PW, EMAIL))


async def test_f5_delete_account_needs_password_and_code(post: Post, db: Database, totp_secret: str) -> None:
    _problem(await post({"password": WRONG_PW, "code": pyotp.TOTP(totp_secret).now()}), 403, "wrong_password")
    _problem(await post({"password": RIGHT_PW}), 403, "mfa_code_invalid")
    _problem(await post({"password": RIGHT_PW, "code": "ZZZZ-ZZZZ-ZZZZ-ZZZZ"}), 403, "mfa_code_invalid")
    await _untouched(db)


async def test_f5_delete_account_takes_a_totp_or_recovery_code(
    app: FastAPI, post: Post, db: Database, totp_secret: str
) -> None:
    code = pyotp.TOTP(totp_secret).at(app.state.clock.wall())
    assert (await post({"password": RIGHT_PW, "code": code})).status_code == 202
    assert await _count(db, Child) == 0


async def test_f5_delete_account_takes_a_recovery_code(post: Post, db: Database, totp_secret: str) -> None:
    assert (await post({"password": RIGHT_PW, "code": RECOVERY})).status_code == 202
    assert (await _count(db, Child), await _count(db, RecoveryCode)) == (0, 0)


async def test_f5_delete_account_wrong_passwords_lock(post: Post, db: Database) -> None:
    for _ in range(4):
        _problem(await post({"password": WRONG_PW}), 403, "wrong_password")
    _problem(await post({"password": WRONG_PW}), 423, "account_locked")
    _problem(await post({"password": RIGHT_PW}), 429, "rate_limited")  # the sixth within the hour
    await _untouched(db)


async def test_f5_delete_account_checks_csrf(call: Call, post: Post, db: Database) -> None:
    body = {"password": RIGHT_PW}
    _problem(await call("POST", ROUTE, json=body), 401, "not_authenticated")
    for headers in ({"csrf": "wrong"}, {"csrf": None}, {"origin": "https://evil.example"}, {"origin": None}):
        _problem(await post(body, **headers), 403, "csrf_failed")
    await _untouched(db)


@pytest.mark.parametrize("body", [{}, {"password": ""}, {"password": RIGHT_PW, "code": "1"}, {"password": 1}, {"x": 1}])
async def test_f5_delete_account_bad_body(post: Post, db: Database, body: dict[str, Any]) -> None:
    assert (await post(body)).status_code == 422
    await _untouched(db)


async def test_f3_4_delete_account_offline_pc_still_cleans_up(
    app: FastAPI, call: Call, post: Post, db: Database, family: Family, clock: FixedClock
) -> None:
    """The PC was off: its first heartbeat brings the signed command, its ack revokes it, the job removes the rest."""
    assert (await post({"password": RIGHT_PW})).status_code == 202
    clock.advance(timedelta(days=20))
    agent = {"Authorization": f"Bearer {app.state.tokens.issue_access(family.device_id)}"}
    beat = {
        "device_id": str(family.device_id), "agent_version": "0.3.1", "policy_version": 0, "state": "ACTIVE",
        "used_today_sec": 0, "budget_used": {}, "outbox_len": 0, "mono_uptime_sec": 60, "wall_clock_skew_sec": 0,
        "flags": [],
    }  # fmt: skip
    answer = await call("POST", "/api/v1/heartbeat", json=beat, headers=agent)
    (envelope,) = answer.json()["pending_commands"]
    assert (envelope["body"]["kind"], envelope["body"]["child_id"]) == ("deprovision", str(family.child_id))
    uow = SqlUnitOfWork(db.sessions, clock)
    await ApplyRetention(uow, clock)()
    assert (await _count(db, Parent), await _count(db, Device)) == (1, 1)  # still waiting for the PC
    ack = {"result": "done", "code": "ok"}
    acked = await call("POST", f"/api/v1/commands/{envelope['body']['cmd_id']}/ack", json=ack, headers=agent)
    assert acked.status_code < 300, acked.text
    async with db.sessions() as session:
        assert await session.scalar(select(Device.status)) == "revoked"
    await ApplyRetention(uow, clock)()
    assert (await _count(db, Parent), await _count(db, Device)) == (0, 0)


async def test_f3_4_upload_after_deletion_is_refused(
    app: FastAPI, call: Call, post: Post, db: Database, family: Family
) -> None:
    assert (await post({"password": RIGHT_PW})).status_code == 202
    agent = {"Authorization": f"Bearer {app.state.tokens.issue_access(family.device_id)}"}
    eid = str(uuid.uuid4())
    event = {
        "eid": eid, "ts": app.state.clock.wall().isoformat(), "device_id": str(family.device_id),
        "child_id": str(family.child_id), "type": "app_stop", "subject": "game.exe", "duration_sec": 5,
        "policy_id": str(uuid.uuid4()),
    }  # fmt: skip
    answer = await call("POST", "/api/v1/events:batch", json={"events": [event]}, headers=agent)
    assert answer.json()["rejected"] == [eid], answer.text
    assert await _count(db, UsageEvent) == 0


async def test_f3_4_same_email_can_have_a_new_account(
    app: FastAPI, call: Call, post: Post, db: Database, pid: uuid.UUID
) -> None:
    assert (await post({"password": RIGHT_PW})).status_code == 202
    new = uuid.uuid4()
    async with db.sessions() as session, session.begin():
        cipher = app.state.field_cipher
        session.add(
            Parent(
                id=new, email_enc=cipher.encrypt(EncryptedColumn.PARENT_EMAIL, new, EMAIL),
                email_hash=app.state.email_hasher.hash(EMAIL), pw_hash=CHEAP.hash(RIGHT_PW),
                account_name_enc=cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, new, "Lan"),
            )
        )  # fmt: skip
    assert await _log_in(call, app) == 200
    async with db.sessions() as session:
        assert set(await session.scalars(select(Parent.id))) == {pid, new}
