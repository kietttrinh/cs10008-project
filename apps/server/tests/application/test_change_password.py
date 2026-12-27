"""``ChangePassword``: a logged-in parent replaces the password (spec T-113 §2).

Owner: SV-Server · Task: T-113
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from argon2 import PasswordHasher
from ogk_server.application.change_password import ChangePassword
from ogk_server.application.login import AccountLocked, NotAuthenticated, SessionContext
from ogk_server.application.mail_jobs import MailOutbox
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.password_rules import PasswordRuleError
from ogk_server.application.ports import Actor, EncryptedColumn
from ogk_server.application.totp_settings import ConfirmPassword, WrongPassword
from ogk_server.application.totp_setups import TotpSetups
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.sessions import new_csrf_secret, new_session_id
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.mail import FakeMailSender
from ogk_server.infra.models import AuditLog, Device, EnrollCode, Parent, ParentSession
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import delete, select, update

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, Seed

OLD_PW = "the old phrase here"  # test value, not a secret
NEW_PW = "a brand new phrase"  # test value, not a secret
WRONG_PW = "not the right one"  # test value, not a secret
IP = "198.51.100.23"
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)

Meanwhile = Callable[[], Awaitable[None]]


class SpyHasher(PasswordService):
    """Cheap Argon2; counts ``hash`` calls and can commit something else while hashing."""

    def __init__(self) -> None:
        super().__init__(CHEAP)
        self.calls = 0
        self.meanwhile: Meanwhile | None = None

    async def hash(self, password: str) -> str:
        self.calls += 1
        if self.meanwhile is not None:
            await self.meanwhile()
        return await super().hash(password)


@pytest.fixture
def passwords() -> SpyHasher:
    return SpyHasher()


@pytest.fixture
def mailer() -> FakeMailSender:
    return FakeMailSender()


@pytest.fixture
def outbox(mailer: FakeMailSender) -> MailOutbox:
    return MailOutbox(mailer)


@pytest.fixture
async def family(db: Database, seed: Seed) -> Family:
    fam = await seed()
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).values(pw_hash=CHEAP.hash(OLD_PW)))
    return fam


Build = Callable[..., ChangePassword]


@pytest.fixture
def build(
    db: Database, clock: FixedClock, field_cipher: AesGcmFieldCipher, passwords: SpyHasher, outbox: MailOutbox
) -> Build:
    def _build(notices: MailOutbox | None = outbox) -> ChangePassword:
        uow = SqlUnitOfWork(db.sessions, clock)
        return ChangePassword(
            uow,
            SqlUnitOfWork(db.read_sessions, clock, read_only=True),
            ConfirmPassword(uow, passwords, clock),
            field_cipher,
            passwords,
            notices,
            MailTexts("Asia/Ho_Chi_Minh", "help@org.example"),
            TotpSetups(clock),
            clock,
        )

    return _build


@pytest.fixture
def change(build: Build) -> ChangePassword:
    return build()


async def _context(db: Database, clock: FixedClock, parent_id: uuid.UUID, *, pending: bool = False) -> SessionContext:
    """A new session of the parent, and the account as that session's request reads it now."""
    _, id_hash = new_session_id()
    async with db.sessions() as s, s.begin():
        s.add(
            ParentSession(
                id_hash=id_hash,
                parent_id=parent_id,
                expires_at=clock.wall() + timedelta(hours=1),
                csrf_secret=new_csrf_secret(),
                mfa_pending=pending,
            )
        )
    async with SqlUnitOfWork(db.read_sessions, clock, read_only=True) as u:
        parent = await u.parents.get(Actor.parent(parent_id))
        now = clock.wall()
        session = await (u.sessions.get_pending(id_hash, now) if pending else u.sessions.get(id_hash))
    assert session is not None
    return SessionContext(parent, session)


@pytest.fixture
async def context(db: Database, clock: FixedClock, family: Family) -> SessionContext:
    return await _context(db, clock, family.parent_id)


async def _parent(db: Database, parent_id: uuid.UUID) -> Parent:
    async with db.sessions() as s:
        return await s.get_one(Parent, parent_id)


async def _all(db: Database, column: Any) -> list[Any]:
    async with db.sessions() as s:
        return list(await s.scalars(select(column)))


async def _assert_unchanged(db: Database, family: Family, outbox: MailOutbox, mailer: FakeMailSender) -> None:
    assert CHEAP.verify((await _parent(db, family.parent_id)).pw_hash, OLD_PW)
    assert await _all(db, AuditLog.action) == []
    await outbox.drain()
    assert mailer.sent == []


async def test_f5_change_password_replaces_the_hash_and_ends_other_sessions(
    db: Database, change: ChangePassword, family: Family, clock: FixedClock, context: SessionContext
) -> None:
    await _context(db, clock, family.parent_id)
    await _context(db, clock, family.parent_id, pending=True)
    await change(context, OLD_PW, NEW_PW, IP)
    assert CHEAP.verify((await _parent(db, family.parent_id)).pw_hash, NEW_PW)
    assert await _all(db, ParentSession.id_hash) == [context.session.id_hash]


async def test_f5_change_password_audit_row(
    db: Database, change: ChangePassword, family: Family, context: SessionContext
) -> None:
    await change(context, OLD_PW, NEW_PW, IP)
    (row,) = await _all(db, AuditLog)
    assert (row.action, row.actor_role, row.actor_id, row.target, row.ip) == (
        "account.password_changed",
        "parent",
        family.parent_id,
        f"parent:{family.parent_id}",
        IP,
    )
    assert (row.old_value, row.new_value) == (None, None)


async def test_f5_change_password_wrong_current_counts_and_locks(
    db: Database,
    change: ChangePassword,
    family: Family,
    clock: FixedClock,
    context: SessionContext,
    outbox: MailOutbox,
    mailer: FakeMailSender,
) -> None:
    for _ in range(4):
        with pytest.raises(WrongPassword):
            await change(context, WRONG_PW, NEW_PW, IP)
    assert (await _parent(db, family.parent_id)).failed_logins == 4
    with pytest.raises(AccountLocked):
        await change(context, WRONG_PW, NEW_PW, IP)
    locked = await _context(db, clock, family.parent_id)  # the next request reads the lock
    with pytest.raises(AccountLocked):
        await change(locked, OLD_PW, NEW_PW, IP)
    await _assert_unchanged(db, family, outbox, mailer)


@pytest.mark.parametrize("length", [9, 129])
async def test_f5_change_password_length_is_checked_before_argon2(
    db: Database, change: ChangePassword, family: Family, context: SessionContext, passwords: SpyHasher, length: int
) -> None:
    with pytest.raises(PasswordRuleError) as error:
        await change(context, WRONG_PW, "x" * length, IP)
    assert error.value.code == "password_length"
    assert (await _parent(db, family.parent_id)).failed_logins == 0  # the current one was not even verified
    assert passwords.calls == 0


@pytest.mark.parametrize("which", ["email", "name"])
async def test_f5_change_password_refuses_the_email_or_name(
    db: Database,
    change: ChangePassword,
    family: Family,
    clock: FixedClock,
    field_cipher: AesGcmFieldCipher,
    outbox: MailOutbox,
    mailer: FakeMailSender,
    which: str,
) -> None:
    pid = family.parent_id
    values = {
        "email_enc": field_cipher.encrypt(EncryptedColumn.PARENT_EMAIL, pid, "lan.nguyen@ogk.example"),
        "account_name_enc": field_cipher.encrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, pid, "Mẹ Lan Nguyễn"),
    }
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).values(**values))
    context = await _context(db, clock, pid)
    same = {"email": "LAN.Nguyen@ogk.example", "name": "mẹ lan nguyễn"}[which]
    with pytest.raises(WrongPassword):  # the rule never answers before the current password is proven
        await change(context, WRONG_PW, same, IP)
    with pytest.raises(PasswordRuleError) as error:
        await change(context, OLD_PW, same, IP)
    assert error.value.code == "password_same"
    await _assert_unchanged(db, family, outbox, mailer)


async def test_f5_change_password_stops_when_the_session_ended_meanwhile(
    db: Database,
    change: ChangePassword,
    family: Family,
    context: SessionContext,
    passwords: SpyHasher,
    outbox: MailOutbox,
    mailer: FakeMailSender,
) -> None:
    """A reset, or a change from another session, deletes this session while the hash is computed."""

    async def end_sessions() -> None:
        async with db.sessions() as s, s.begin():
            await s.execute(delete(ParentSession))

    passwords.meanwhile = end_sessions
    with pytest.raises(NotAuthenticated):
        await change(context, OLD_PW, NEW_PW, IP)
    await _assert_unchanged(db, family, outbox, mailer)


async def test_f5_change_password_twice_from_one_session_only_the_first_wins(
    db: Database, change: ChangePassword, family: Family, context: SessionContext, passwords: SpyHasher
) -> None:
    winner = CHEAP.hash("the first change won")

    async def other_change() -> None:
        async with db.sessions() as s, s.begin():
            await s.execute(update(Parent).values(pw_hash=winner))

    passwords.meanwhile = other_change
    with pytest.raises(WrongPassword):
        await change(context, OLD_PW, NEW_PW, IP)
    assert (await _parent(db, family.parent_id)).pw_hash == winner
    assert await _all(db, AuditLog.action) == []


async def test_f5_change_password_blocks_a_login_in_flight(
    db: Database, change: ChangePassword, family: Family, clock: FixedClock, context: SessionContext
) -> None:
    await change(context, OLD_PW, NEW_PW, IP)
    _, id_hash = new_session_id()
    async with SqlUnitOfWork(db.sessions, clock) as u:
        now = clock.wall()
        old_hash = context.parent.pw_hash  # what the login verified before the change
        assert not await u.sessions.add_if_hash_matches(
            family.parent_id, old_hash, id_hash, now + timedelta(hours=1), new_csrf_secret(), now=now
        )


async def test_f5_change_password_keeps_totp_and_devices(
    db: Database, change: ChangePassword, family: Family, clock: FixedClock
) -> None:
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).values(totp_secret_enc="t" * 40, totp_failures=2))
    await change(await _context(db, clock, family.parent_id), OLD_PW, NEW_PW, IP)
    parent = await _parent(db, family.parent_id)
    assert (parent.totp_secret_enc, parent.totp_failures) == ("t" * 40, 2)
    assert await _all(db, Device.status) == ["active"]


async def test_f5_change_password_deletes_unused_pairing_codes(
    db: Database, change: ChangePassword, family: Family, clock: FixedClock, context: SessionContext
) -> None:
    now = clock.wall()
    code = {"child_id": family.child_id, "created_at": now, "expires_at": now + timedelta(minutes=10)}
    async with db.sessions() as s, s.begin():
        s.add_all([EnrollCode(code_hash="u" * 64, **code), EnrollCode(code_hash="d" * 64, used_at=now, **code)])
    await change(context, OLD_PW, NEW_PW, IP)
    assert await _all(db, EnrollCode.code_hash) == ["d" * 64]


async def test_f5_change_password_mails_a_notice_without_a_link(
    change: ChangePassword, context: SessionContext, outbox: MailOutbox, mailer: FakeMailSender
) -> None:
    await change(context, OLD_PW, NEW_PW, IP)
    await outbox.drain()
    (mail,) = mailer.sent
    assert mail.purpose == "password_changed"
    assert mail.to.endswith("@example.test")
    assert "http" not in mail.body and IP not in mail.body and "help@org.example" in mail.body


@pytest.mark.parametrize("case", ["no outbox", "refused"])
async def test_f5_change_password_succeeds_without_mail(
    db: Database, build: Build, family: Family, context: SessionContext, outbox: MailOutbox, case: str
) -> None:
    class Broken(FakeMailSender):
        async def send(self, *_: Any) -> bool:
            raise OSError("smtp down")

    notices = None if case == "no outbox" else MailOutbox(Broken())
    await build(notices)(context, OLD_PW, NEW_PW, IP)
    if notices is not None:
        await notices.drain()
    assert CHEAP.verify((await _parent(db, family.parent_id)).pw_hash, NEW_PW)
