"""``ConfirmPasswordReset``: the link proves the mailbox, then the password is replaced
(spec T-085 §2.2 "Confirm", §3.13, §3.14).

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import asyncio
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from argon2 import PasswordHasher
from ogk_server.application.email_links import new_token
from ogk_server.application.mail_jobs import MailOutbox
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.password_reset import RESET_TTL, ConfirmPasswordReset, ResetLinkInvalid
from ogk_server.application.password_rules import PasswordRuleError
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.sessions import new_csrf_secret, new_session_id
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.mail import FakeMailSender
from ogk_server.infra.models import AuditLog, Device, EnrollCode, Parent, ParentSession, PasswordReset, RefreshToken
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import func, select, update

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, HoldWriteLock, Seed

NEW_PW = "a brand new phrase"  # test value, not a secret
OLD_PW = "the old phrase here"  # test value, not a secret
IP = "198.51.100.23"
FAR = datetime(2027, 6, 1, tzinfo=UTC)
CHEAP = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


class SpyHasher(PasswordService):
    """Cheap Argon2 parameters; counts ``hash`` calls."""

    def __init__(self) -> None:
        super().__init__(CHEAP)
        self.calls = 0

    async def hash(self, password: str) -> str:
        self.calls += 1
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


def _confirm(
    db: Database,
    clock: FixedClock,
    cipher: AesGcmFieldCipher,
    passwords: SpyHasher,
    outbox: MailOutbox,
) -> ConfirmPasswordReset:
    return ConfirmPasswordReset(
        SqlUnitOfWork(db.sessions, clock),
        SqlUnitOfWork(db.read_sessions, clock, read_only=True),
        cipher,
        passwords,
        outbox,
        MailTexts("Asia/Ho_Chi_Minh", "help@org.example"),
        clock,
    )


@pytest.fixture
def confirm(
    db: Database,
    clock: FixedClock,
    field_cipher: AesGcmFieldCipher,
    passwords: SpyHasher,
    outbox: MailOutbox,
) -> ConfirmPasswordReset:
    return _confirm(db, clock, field_cipher, passwords, outbox)


@pytest.fixture
async def family(db: Database, seed: Seed) -> Family:
    """A parent with the old password, 3 failed logins, one child, one device and its refresh token."""
    fam = await seed()
    async with db.sessions() as s, s.begin():
        await s.execute(
            update(Parent).where(Parent.id == fam.parent_id).values(pw_hash=CHEAP.hash(OLD_PW), failed_logins=3)
        )
        s.add(RefreshToken(token_hash="r" * 64, device_id=fam.device_id, family_id=uuid.uuid4(), expires_at=FAR))
    return fam


async def _link(db: Database, clock: FixedClock, parent_id: uuid.UUID) -> str:
    token, digest = new_token()
    now = clock.wall()
    async with SqlUnitOfWork(db.sessions, clock) as u:
        await u.password_resets.add(parent_id, digest, now, now + RESET_TTL)
        await u.commit()
    return token


async def _parent(db: Database, parent_id: uuid.UUID) -> Parent:
    async with db.sessions() as s:
        row = await s.get(Parent, parent_id)
        assert row is not None
        return row


async def _count(db: Database, model: type, *where: object) -> int:  # type: ignore[type-arg]
    async with db.sessions() as s:
        return int(await s.scalar(select(func.count()).select_from(model).where(*where)) or 0)  # type: ignore[arg-type]


async def _open_session(db: Database, clock: FixedClock, parent_id: uuid.UUID) -> None:
    _, id_hash = new_session_id()
    async with db.sessions() as s, s.begin():
        s.add(
            ParentSession(
                id_hash=id_hash,
                parent_id=parent_id,
                expires_at=clock.wall() + timedelta(hours=1),
                csrf_secret=new_csrf_secret(),
            )
        )


async def test_f5_reset_confirm_replaces_password(
    db: Database,
    confirm: ConfirmPasswordReset,
    family: Family,
    clock: FixedClock,
    outbox: MailOutbox,
    mailer: FakeMailSender,
) -> None:
    await _open_session(db, clock, family.parent_id)
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).where(Parent.id == family.parent_id).values(locked_until=clock.wall()))
    token = await _link(db, clock, family.parent_id)
    await confirm(token, NEW_PW, IP)
    parent = await _parent(db, family.parent_id)
    assert CHEAP.verify(parent.pw_hash, NEW_PW)
    assert (parent.failed_logins, parent.locked_until) == (0, None)
    assert await _count(db, PasswordReset, PasswordReset.used_at.is_not(None)) == 1
    assert await _count(db, ParentSession) == 0  # every session of the parent destroyed
    async with db.sessions() as s:
        audits = (await s.scalars(select(AuditLog))).all()
    assert [(a.action, a.actor_role, a.actor_id, a.target, a.ip) for a in audits] == [
        ("parent.password_reset", "parent", family.parent_id, f"parent:{family.parent_id}", IP)
    ]
    await outbox.drain()
    (mail,) = mailer.sent
    assert (mail.purpose, mail.subject) == ("password_changed", "[OGK] Mật khẩu tài khoản đã được thay đổi")
    assert mail.to.endswith("@example.test")
    assert "http" not in mail.body and "help@org.example" in mail.body  # no link; the operator contact


async def test_reset_confirm_revokes_unused_enroll_codes(
    db: Database, confirm: ConfirmPasswordReset, family: Family, clock: FixedClock
) -> None:
    now = clock.wall()
    async with db.sessions() as s, s.begin():
        s.add(EnrollCode(code_hash="u" * 64, child_id=family.child_id, created_at=now, expires_at=now + RESET_TTL))
        s.add(
            EnrollCode(
                code_hash="d" * 64, child_id=family.child_id, created_at=now, expires_at=now + RESET_TTL, used_at=now
            )
        )
    await confirm(await _link(db, clock, family.parent_id), NEW_PW, IP)
    async with db.sessions() as s:
        assert list(await s.scalars(select(EnrollCode.code_hash))) == ["d" * 64]  # the used one is history


async def test_reset_keeps_totp_secret(
    db: Database, confirm: ConfirmPasswordReset, family: Family, clock: FixedClock
) -> None:
    """TOTP is not cleared (§3.14); login still refuses a TOTP account until T-099 (fail closed)."""
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).where(Parent.id == family.parent_id).values(totp_secret_enc="t" * 40))
    await confirm(await _link(db, clock, family.parent_id), NEW_PW, IP)
    assert (await _parent(db, family.parent_id)).totp_secret_enc == "t" * 40


async def test_reset_keeps_device_tokens(
    db: Database, confirm: ConfirmPasswordReset, family: Family, clock: FixedClock
) -> None:
    await confirm(await _link(db, clock, family.parent_id), NEW_PW, IP)
    async with db.sessions() as s:
        assert (await s.get(Device, family.device_id)).status == "active"  # type: ignore[union-attr]
        token = await s.get(RefreshToken, "r" * 64)
    assert token is not None and token.used is False


async def test_reset_blocks_inflight_login_session(
    db: Database, confirm: ConfirmPasswordReset, family: Family, clock: FixedClock
) -> None:
    """A login that verified the old password before the reset commits no session after it (T-050 CAS)."""
    old_hash = (await _parent(db, family.parent_id)).pw_hash  # the hash the login verified against
    await confirm(await _link(db, clock, family.parent_id), NEW_PW, IP)
    _, id_hash = new_session_id()
    async with SqlUnitOfWork(db.sessions, clock) as u:
        added = await u.sessions.add_if_hash_matches(
            family.parent_id, old_hash, id_hash, clock.wall() + timedelta(hours=1), new_csrf_secret(), now=clock.wall()
        )
        await u.commit()
    assert added is False
    assert await _count(db, ParentSession) == 0


async def test_f5_reset_token_single_use(
    db: Database, confirm: ConfirmPasswordReset, family: Family, clock: FixedClock
) -> None:
    token = await _link(db, clock, family.parent_id)
    await confirm(token, NEW_PW, IP)
    after_first = (await _parent(db, family.parent_id)).pw_hash
    with pytest.raises(ResetLinkInvalid):
        await confirm(token, "another new phrase", IP)
    assert (await _parent(db, family.parent_id)).pw_hash == after_first


async def test_reset_confirm_concurrent_claim(
    db: Database,
    clock: FixedClock,
    field_cipher: AesGcmFieldCipher,
    passwords: SpyHasher,
    outbox: MailOutbox,
    family: Family,
) -> None:
    token = await _link(db, clock, family.parent_id)
    first, second = (_confirm(db, clock, field_cipher, passwords, outbox) for _ in range(2))
    results = await asyncio.gather(first(token, NEW_PW, IP), second(token, NEW_PW, IP), return_exceptions=True)
    assert sorted(type(r).__name__ for r in results) == ["NoneType", "ResetLinkInvalid"]
    assert await _count(db, AuditLog) == 1


@pytest.mark.parametrize(("age", "works"), [(RESET_TTL - timedelta(seconds=1), True), (RESET_TTL, False)])
async def test_f5_reset_token_expires_after_5_minutes(
    db: Database, confirm: ConfirmPasswordReset, family: Family, clock: FixedClock, age: timedelta, works: bool
) -> None:
    token = await _link(db, clock, family.parent_id)
    clock.advance(age)
    if works:
        await confirm(token, NEW_PW, IP)
    else:
        with pytest.raises(ResetLinkInvalid):
            await confirm(token, NEW_PW, IP)
        assert CHEAP.verify((await _parent(db, family.parent_id)).pw_hash, OLD_PW)


@pytest.mark.parametrize("token", ["", "short", "!" * 43, "a" * 44, "a" * 256, secrets.token_urlsafe(32)])
async def test_f5_reset_bad_token_is_generic(
    confirm: ConfirmPasswordReset, family: Family, passwords: SpyHasher, token: str
) -> None:
    with pytest.raises(ResetLinkInvalid):
        await confirm(token, NEW_PW, IP)
    assert passwords.calls == 0


async def test_reset_confirm_bad_token_does_not_hash_or_lock(
    confirm: ConfirmPasswordReset, family: Family, passwords: SpyHasher, hold_write_lock: HoldWriteLock
) -> None:
    async with hold_write_lock():
        with pytest.raises(ResetLinkInvalid):
            await asyncio.wait_for(confirm(secrets.token_urlsafe(32), NEW_PW, IP), timeout=2)
    assert passwords.calls == 0


@pytest.mark.parametrize("weak", ["short", "x" * 129])
async def test_f5_reset_confirm_rejects_weak_password(
    db: Database, confirm: ConfirmPasswordReset, family: Family, clock: FixedClock, passwords: SpyHasher, weak: str
) -> None:
    token = await _link(db, clock, family.parent_id)
    with pytest.raises(PasswordRuleError):
        await confirm(token, weak, IP)
    assert passwords.calls == 0
    await confirm(token, NEW_PW, IP)  # the token stayed unused


async def test_f5_reset_confirm_rejects_the_email_as_password(
    db: Database, confirm: ConfirmPasswordReset, family: Family, clock: FixedClock, field_cipher: AesGcmFieldCipher
) -> None:
    email = f"{family.parent_id.hex[:8]}@example.test"  # what the seed stores
    token = await _link(db, clock, family.parent_id)
    with pytest.raises(PasswordRuleError) as err:
        await confirm(token, email.upper(), IP)
    assert err.value.code == "password_same"


async def test_reset_link_that_expires_while_waiting_for_the_write_lock_is_refused(
    db: Database, confirm: ConfirmPasswordReset, family: Family, clock: FixedClock, hold_write_lock: HoldWriteLock
) -> None:
    """Review #145 round 2, nit: the reset twin of the signup test. The clock is read only once
    ``begin()`` holds the write lock, so a link that expired during the wait is not claimed."""
    before = (await _parent(db, family.parent_id)).pw_hash
    token = await _link(db, clock, family.parent_id)
    async with hold_write_lock():
        task = asyncio.create_task(confirm(token, NEW_PW, IP))
        await asyncio.sleep(0.3)  # hashed, now waiting for the lock
        assert not task.done()
        clock.advance(RESET_TTL + timedelta(seconds=1))
    with pytest.raises(ResetLinkInvalid):
        await asyncio.wait_for(task, timeout=5)
    assert (await _parent(db, family.parent_id)).pw_hash == before


async def _mark_for_deletion(db: Database, parent_id: uuid.UUID, clock: FixedClock) -> None:
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).where(Parent.id == parent_id).values(deletion_requested_at=clock.wall()))


async def _assert_untouched(db: Database, before: Parent, outbox: MailOutbox, mailer: FakeMailSender) -> None:
    after = await _parent(db, before.id)
    assert (after.pw_hash, after.failed_logins) == (before.pw_hash, before.failed_logins)
    assert await _count(db, AuditLog) == 0
    assert await _count(db, PasswordReset, PasswordReset.used_at.is_not(None)) == 0  # the claim rolled back
    await outbox.drain()
    assert mailer.sent == []


async def test_f5_reset_confirm_refuses_an_account_marked_for_deletion(
    db: Database,
    confirm: ConfirmPasswordReset,
    family: Family,
    clock: FixedClock,
    passwords: SpyHasher,
    outbox: MailOutbox,
    mailer: FakeMailSender,
) -> None:
    """T-046 D8: a link issued before phase 1 is refused like any dead link, before Argon2 runs."""
    token = await _link(db, clock, family.parent_id)
    await _mark_for_deletion(db, family.parent_id, clock)
    before = await _parent(db, family.parent_id)
    with pytest.raises(ResetLinkInvalid):
        await confirm(token, NEW_PW, IP)
    assert passwords.calls == 0
    await _assert_untouched(db, before, outbox, mailer)


async def test_f5_reset_confirm_rechecks_the_deletion_mark_in_the_write_transaction(
    db: Database,
    family: Family,
    clock: FixedClock,
    field_cipher: AesGcmFieldCipher,
    outbox: MailOutbox,
    mailer: FakeMailSender,
) -> None:
    """T-046 D8: phase 1 commits while the new password is being hashed."""

    class MarkedWhileHashing(SpyHasher):
        async def hash(self, password: str) -> str:
            await _mark_for_deletion(db, family.parent_id, clock)
            return await super().hash(password)

    token = await _link(db, clock, family.parent_id)
    before = await _parent(db, family.parent_id)
    with pytest.raises(ResetLinkInvalid):
        await _confirm(db, clock, field_cipher, MarkedWhileHashing(), outbox)(token, NEW_PW, IP)
    await _assert_untouched(db, before, outbox, mailer)
