"""``RequestPasswordReset``, the background job of ``POST /auth/password-reset/request``.

Spec T-085 §2.2 "Request", §3.13, §3.14, §3.18: read-only lookups first, one live link per account,
20 per account and 100 per server in 24 hours, the mail in the parent's locale, never a write lock
for an unknown email.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.email_links import token_hash
from ogk_server.application.mail_jobs import MailOutbox, MailQuota
from ogk_server.application.mail_messages import MailTexts
from ogk_server.application.password_reset import RESET_TTL, RequestPasswordReset
from ogk_server.application.ports import EncryptedColumn
from ogk_server.application.signup import RequestSignup
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.mail import FakeMailSender
from ogk_server.infra.models import AuditLog, Parent, PasswordReset
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select, update
from structlog.testing import capture_logs

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    import uuid

    from conftest import HoldWriteLock, Seed

ORIGIN = "https://ogk.example"
EMAIL = "lan@example.test"


@pytest.fixture(scope="module")
def texts() -> MailTexts:
    return MailTexts("Asia/Ho_Chi_Minh", "help@org.example")


@pytest.fixture
def hasher() -> EmailHasher:
    return EmailHasher(bytes(range(32)))


@pytest.fixture
def mailer() -> FakeMailSender:
    return FakeMailSender()


class _Drained:
    """The job, then a wait for the mails it posted to the outbox (sends no longer run inside a job)."""

    def __init__(self, job: Callable[..., Awaitable[None]], outbox: MailOutbox) -> None:
        self._job, self._outbox = job, outbox

    async def __call__(self, *args: str) -> None:
        await self._job(*args)
        await self._outbox.drain()


def _job(
    db: Database,
    clock: FixedClock,
    hasher: EmailHasher,
    cipher: AesGcmFieldCipher,
    mailer: FakeMailSender,
    texts: MailTexts,
    quota: int = 100,
) -> _Drained:
    outbox = MailOutbox(mailer)
    job = RequestPasswordReset(
        SqlUnitOfWork(db.sessions, clock),
        SqlUnitOfWork(db.read_sessions, clock, read_only=True),
        hasher,
        cipher,
        outbox,
        texts,
        MailQuota("reset", quota),
        clock,
        ORIGIN,
    )
    return _Drained(job, outbox)


@pytest.fixture
def job(
    db: Database,
    clock: FixedClock,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
    mailer: FakeMailSender,
    texts: MailTexts,
) -> _Drained:
    return _job(db, clock, hasher, field_cipher, mailer, texts)


async def _account(
    db: Database,
    seed: Seed,
    hasher: EmailHasher,
    cipher: AesGcmFieldCipher,
    email: str = EMAIL,
    locale: str = "en",
    stored: str | None = None,
) -> uuid.UUID:
    """A parent found by ``email``; ``stored`` (default: ``email``) is the address in ``email_enc``."""
    family = await seed()
    pid = family.parent_id
    email_enc = cipher.encrypt(EncryptedColumn.PARENT_EMAIL, pid, stored or email)
    async with db.sessions() as s, s.begin():
        await s.execute(
            update(Parent)
            .where(Parent.id == pid)
            .values(email_hash=hasher.hash(email), email_enc=email_enc, locale=locale)
        )
    return pid


async def _rows(db: Database) -> list[PasswordReset]:
    async with db.sessions() as s:
        return list((await s.scalars(select(PasswordReset).order_by(PasswordReset.created_at))).all())


async def test_f5_reset_request_sends_link(
    db: Database,
    job: _Drained,
    mailer: FakeMailSender,
    clock: FixedClock,
    seed: Seed,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
) -> None:
    parent_id = await _account(db, seed, hasher, field_cipher)
    await job("Lan@Example.test")
    (row,) = await _rows(db)
    assert (row.parent_id, row.created_at, row.expires_at, row.used_at) == (
        parent_id,
        clock.wall(),
        clock.wall() + RESET_TTL,
        None,
    )
    assert RESET_TTL == timedelta(minutes=5)
    (mail,) = mailer.sent
    assert (mail.to, mail.purpose, mail.subject) == (EMAIL, "reset", "[OGK] Password reset request")  # parent's locale
    link = next(word for word in mail.body.split() if word.startswith(ORIGIN))
    assert link.startswith(f"{ORIGIN}/reset-password#t=")
    assert token_hash(link.split("#t=")[1]) == row.token_hash
    assert mailer.deadlines == [row.expires_at]


async def test_f5_reset_request_unknown_email_is_generic(db: Database, job: _Drained, mailer: FakeMailSender) -> None:
    await job(EMAIL)
    assert await _rows(db) == [] and mailer.sent == []


async def test_f5_reset_unknown_email_takes_no_write_lock(job: _Drained, hold_write_lock: HoldWriteLock) -> None:
    async with hold_write_lock():
        await asyncio.wait_for(job(EMAIL), timeout=2)  # would wait for the lock if it wrote


async def test_f5_reset_request_with_live_link_takes_no_write_lock(
    db: Database,
    job: _Drained,
    seed: Seed,
    hasher: EmailHasher,
    hold_write_lock: HoldWriteLock,
    field_cipher: AesGcmFieldCipher,
) -> None:
    await _account(db, seed, hasher, field_cipher)
    await job(EMAIL)
    async with hold_write_lock():
        await asyncio.wait_for(job(EMAIL), timeout=2)


async def test_reset_attacker_cannot_invalidate_owner_link(
    db: Database,
    job: _Drained,
    mailer: FakeMailSender,
    clock: FixedClock,
    seed: Seed,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
) -> None:
    await _account(db, seed, hasher, field_cipher)
    await job(EMAIL)
    first = (await _rows(db))[0].token_hash
    clock.advance(RESET_TTL - timedelta(seconds=1))
    await job(EMAIL)
    rows = await _rows(db)
    assert [r.token_hash for r in rows] == [first] and len(mailer.sent) == 1  # the first link still works
    clock.advance(timedelta(seconds=1))  # expired
    await job(EMAIL)
    assert len(await _rows(db)) == 2 and len(mailer.sent) == 2


async def test_f5_reset_rate_limited_per_account(
    db: Database,
    job: _Drained,
    mailer: FakeMailSender,
    clock: FixedClock,
    seed: Seed,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
) -> None:
    await _account(db, seed, hasher, field_cipher)
    for _ in range(20):
        await job(EMAIL)
        clock.advance(RESET_TTL)
    await job(EMAIL)
    assert len(mailer.sent) == 20  # at most 20 reset mails per account in any 24 hours
    clock.advance(timedelta(hours=24) - 20 * RESET_TTL + timedelta(seconds=1))
    await job(EMAIL)
    assert len(mailer.sent) == 21


async def test_f5_reset_server_quota_reported_once(
    db: Database,
    clock: FixedClock,
    hasher: EmailHasher,
    mailer: FakeMailSender,
    texts: MailTexts,
    seed: Seed,
    field_cipher: AesGcmFieldCipher,
) -> None:
    job = _job(db, clock, hasher, field_cipher, mailer, texts, quota=2)
    for n in range(4):
        await _account(db, seed, hasher, field_cipher, email=f"p{n}@example.test")
    with capture_logs() as events:
        for n in range(4):
            await job(f"p{n}@example.test")
    assert len(mailer.sent) == 2
    assert [e["event"] for e in events].count("mail_quota_exhausted") == 1
    async with db.sessions() as s:
        audits = (await s.scalars(select(AuditLog))).all()
    assert [(a.action, a.actor_role, a.target, a.ip) for a in audits] == [
        ("mail.quota_exhausted", "system", "mail:reset", None)
    ]
    assert "p2@example.test" not in repr(events)


async def test_mail_quota_per_flow_independent(
    db: Database,
    clock: FixedClock,
    hasher: EmailHasher,
    mailer: FakeMailSender,
    texts: MailTexts,
    seed: Seed,
    field_cipher: AesGcmFieldCipher,
) -> None:
    """Signup rows never count against the reset quota (§3.18 "Why per flow")."""
    signup_outbox = MailOutbox(mailer)
    signup_job = RequestSignup(
        SqlUnitOfWork(db.sessions, clock),
        SqlUnitOfWork(db.read_sessions, clock, read_only=True),
        hasher,
        field_cipher,
        signup_outbox,
        texts,
        MailQuota("signup", 1),
        clock,
        ORIGIN,
    )
    signup = _Drained(signup_job, signup_outbox)
    await signup("new1@example.test", "vi")
    await signup("new2@example.test", "vi")  # signup quota used up
    await _account(db, seed, hasher, field_cipher)
    await _job(db, clock, hasher, field_cipher, mailer, texts, quota=1)(EMAIL)
    assert [m.purpose for m in mailer.sent] == ["signup", "reset"]


async def test_f5_reset_request_skips_a_non_parent_role(
    db: Database,
    job: _Drained,
    mailer: FakeMailSender,
    seed: Seed,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
) -> None:
    """An account login refuses (a stored role other than ``parent``) gets no link either."""
    parent_id = await _account(db, seed, hasher, field_cipher)
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).where(Parent.id == parent_id).values(role="admin"))
    await job(EMAIL)
    assert await _rows(db) == [] and mailer.sent == []


async def test_f5_reset_request_race_same_account(
    db: Database,
    clock: FixedClock,
    hasher: EmailHasher,
    mailer: FakeMailSender,
    texts: MailTexts,
    seed: Seed,
    field_cipher: AesGcmFieldCipher,
) -> None:
    await _account(db, seed, hasher, field_cipher)
    first, second = (_job(db, clock, hasher, field_cipher, mailer, texts) for _ in range(2))
    await asyncio.gather(first(EMAIL), second(EMAIL))
    assert len(await _rows(db)) == 1 and len(mailer.sent) == 1


async def test_reset_mail_goes_to_the_stored_address(
    db: Database,
    job: _Drained,
    mailer: FakeMailSender,
    seed: Seed,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
) -> None:
    """Review #145 round 2, should-fix 3: the link goes to the decrypted ``email_enc`` of the account
    found, never to the typed spelling, so the address mailed is always the address that was checked."""
    await _account(db, seed, hasher, field_cipher, email="typed@example.test", stored=EMAIL)
    await job("typed@example.test")
    assert [m.to for m in mailer.sent] == [EMAIL]


async def _mark_for_deletion(db: Database, parent_id: uuid.UUID, clock: FixedClock) -> None:
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).where(Parent.id == parent_id).values(deletion_requested_at=clock.wall()))


async def test_f5_reset_request_skips_an_account_marked_for_deletion(
    db: Database,
    job: _Drained,
    mailer: FakeMailSender,
    clock: FixedClock,
    seed: Seed,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
    hold_write_lock: HoldWriteLock,
) -> None:
    """T-046 D8: no link, no row counted in the quota, and no write lock (like an unknown email)."""
    await _mark_for_deletion(db, await _account(db, seed, hasher, field_cipher), clock)
    async with hold_write_lock():
        await asyncio.wait_for(job(EMAIL), timeout=2)
    assert await _rows(db) == [] and mailer.sent == []


async def test_f5_reset_request_rechecks_the_deletion_mark_in_the_write_transaction(
    db: Database,
    mailer: FakeMailSender,
    texts: MailTexts,
    clock: FixedClock,
    seed: Seed,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
) -> None:
    """T-046 D8: phase 1 commits between the read-only check and the write transaction."""
    parent_id = await _account(db, seed, hasher, field_cipher)

    class MarkedMeanwhile(SqlUnitOfWork):
        async def __aenter__(self) -> SqlUnitOfWork:
            await _mark_for_deletion(db, parent_id, clock)
            return await super().__aenter__()

    outbox = MailOutbox(mailer)
    reader = SqlUnitOfWork(db.read_sessions, clock, read_only=True)
    writer = MarkedMeanwhile(db.sessions, clock)
    quota = MailQuota("reset", 100)
    await RequestPasswordReset(writer, reader, hasher, field_cipher, outbox, texts, quota, clock, ORIGIN)(EMAIL)
    await outbox.drain()
    assert await _rows(db) == [] and mailer.sent == []
