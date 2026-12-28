"""``RequestSignup``, the background job of ``POST /auth/register`` (spec T-085 §2.1 "Request", §3.3, §3.18).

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
from ogk_server.application.ports import EncryptedColumn
from ogk_server.application.signup import SIGNUP_TTL, RequestSignup
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.mail import FakeMailSender
from ogk_server.infra.models import AuditLog, Parent, SignupRequest
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select, update
from structlog.testing import capture_logs

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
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
    quota: int = 50,
) -> _Drained:
    outbox = MailOutbox(mailer)
    job = RequestSignup(
        SqlUnitOfWork(db.sessions, clock),
        SqlUnitOfWork(db.read_sessions, clock, read_only=True),
        hasher,
        cipher,
        outbox,
        texts,
        MailQuota("signup", quota),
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


async def _rows(db: Database) -> list[SignupRequest]:
    async with db.sessions() as s:
        return list((await s.scalars(select(SignupRequest).order_by(SignupRequest.created_at))).all())


async def test_f5_signup_request_sends_link(
    db: Database,
    job: _Drained,
    mailer: FakeMailSender,
    clock: FixedClock,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
) -> None:
    await job("Lan@Example.test ", "vi")
    (row,) = await _rows(db)
    assert row.email_hash == hasher.hash(EMAIL)
    assert field_cipher.decrypt(EncryptedColumn.SIGNUP_REQUEST_EMAIL, row.id, row.email_enc or "") == EMAIL
    assert (row.locale, row.created_at, row.expires_at, row.used_at) == (
        "vi",
        clock.wall(),
        clock.wall() + SIGNUP_TTL,
        None,
    )
    (mail,) = mailer.sent
    assert (mail.to, mail.purpose, mail.subject) == (EMAIL, "signup", "[OGK] Hoàn tất đăng ký tài khoản")
    link = next(word for word in mail.body.split() if word.startswith(ORIGIN))
    assert link.startswith(f"{ORIGIN}/complete-signup#t=")
    assert token_hash(link.split("#t=")[1]) == row.token_hash  # the mail has the token, the row its hash
    assert mailer.deadlines == [row.expires_at]  # never retried after the link expires
    async with db.sessions() as s:
        assert (await s.scalars(select(Parent))).all() == []  # no account before the confirm


async def test_f5_signup_request_existing_email_is_silent(
    db: Database, job: _Drained, mailer: FakeMailSender, seed: Seed, hasher: EmailHasher
) -> None:
    family = await seed()
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).where(Parent.id == family.parent_id).values(email_hash=hasher.hash(EMAIL)))
    await job(EMAIL, "vi")
    assert await _rows(db) == [] and mailer.sent == []


async def test_f5_signup_request_for_existing_email_takes_no_write_lock(
    db: Database, job: _Drained, seed: Seed, hasher: EmailHasher, hold_write_lock: HoldWriteLock
) -> None:
    family = await seed()
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).where(Parent.id == family.parent_id).values(email_hash=hasher.hash(EMAIL)))
    async with hold_write_lock():
        await asyncio.wait_for(job(EMAIL, "vi"), timeout=2)  # would wait for the lock if it wrote


async def test_signup_link_never_replaced(
    db: Database, job: _Drained, mailer: FakeMailSender, clock: FixedClock
) -> None:
    await job(EMAIL, "vi")
    clock.advance(SIGNUP_TTL - timedelta(seconds=1))
    await job(EMAIL, "en")
    assert len(await _rows(db)) == 1 and len(mailer.sent) == 1  # the first link still works
    clock.advance(timedelta(seconds=1))  # now expired
    await job(EMAIL, "en")
    rows = await _rows(db)
    assert len(rows) == 2 and rows[1].locale == "en" and len(mailer.sent) == 2


async def test_f5_signup_mail_limits_per_address(
    db: Database, job: _Drained, mailer: FakeMailSender, clock: FixedClock
) -> None:
    for _ in range(3):
        await job(EMAIL, "vi")
        clock.advance(SIGNUP_TTL)
    await job(EMAIL, "vi")
    assert len(mailer.sent) == 3  # at most 3 signup mails per address in any 24 hours
    clock.advance(timedelta(hours=24) - 3 * SIGNUP_TTL + timedelta(seconds=1))  # the first is over 24 h old
    await job(EMAIL, "vi")
    assert len(mailer.sent) == 4


async def test_f5_signup_mail_limits_server_quota_reported_once(
    db: Database,
    clock: FixedClock,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
    mailer: FakeMailSender,
    texts: MailTexts,
) -> None:
    job = _job(db, clock, hasher, field_cipher, mailer, texts, quota=2)
    with capture_logs() as events:
        for n in range(5):
            await job(f"p{n}@example.test", "vi")
    assert len(mailer.sent) == 2
    assert [e["event"] for e in events].count("mail_quota_exhausted") == 1
    async with db.sessions() as s:
        audits = (await s.scalars(select(AuditLog))).all()
    assert [(a.action, a.actor_role, a.target, a.ip) for a in audits] == [
        ("mail.quota_exhausted", "system", "mail:signup", None)
    ]
    assert "p2@example.test" not in repr(events)


async def test_f5_signup_request_race_same_email(
    db: Database,
    clock: FixedClock,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
    mailer: FakeMailSender,
    texts: MailTexts,
) -> None:
    """Two jobs for the same email at once: one row and one mail (the write transaction re-checks)."""
    first, second = (_job(db, clock, hasher, field_cipher, mailer, texts) for _ in range(2))
    await asyncio.gather(first(EMAIL, "vi"), second(EMAIL, "vi"))
    assert len(await _rows(db)) == 1 and len(mailer.sent) == 1


async def test_quota_filled_between_the_two_checks_is_reported(
    db: Database,
    clock: FixedClock,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
    mailer: FakeMailSender,
    texts: MailTexts,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review #145: ``_store`` ignored ``report_now``, so a quota first found full there was never audited."""
    job = _job(db, clock, hasher, field_cipher, mailer, texts, quota=1)
    await job("first@example.test", "vi")
    quota: MailQuota = job._job._quota  # type: ignore[attr-defined]
    real_check = quota.check
    answers = iter([(True, False)])  # the read-only check still sees room (the other row is not visible yet)
    monkeypatch.setattr(quota, "check", lambda sent: next(answers, None) or real_check(sent))
    await job("second@example.test", "vi")
    assert len(mailer.sent) == 1
    async with db.sessions() as s:
        actions = list(await s.scalars(select(AuditLog.action)))
    assert actions == ["mail.quota_exhausted"]


async def test_failed_quota_audit_is_reported_again(
    db: Database,
    clock: FixedClock,
    hasher: EmailHasher,
    field_cipher: AesGcmFieldCipher,
    mailer: FakeMailSender,
    texts: MailTexts,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review #145: the report was marked done before the audit commit, so a failed write silenced it."""
    job = _job(db, clock, hasher, field_cipher, mailer, texts, quota=1)
    await job("first@example.test", "vi")
    real_commit = SqlUnitOfWork.commit
    failures = iter([True])

    async def flaky_commit(self: SqlUnitOfWork) -> None:
        if next(failures, False):
            raise RuntimeError("disk full")
        await real_commit(self)

    monkeypatch.setattr(SqlUnitOfWork, "commit", flaky_commit)
    with pytest.raises(RuntimeError):
        await job("second@example.test", "vi")
    await job("third@example.test", "vi")
    async with db.sessions() as s:
        actions = list(await s.scalars(select(AuditLog.action)))
    assert actions == ["mail.quota_exhausted"]
