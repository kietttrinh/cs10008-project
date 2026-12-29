"""``ConfirmSignup``: the link proves the email, then the account and its session are created
(spec T-085 §2.1 "Confirm", §3.3).

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from argon2 import PasswordHasher
from ogk_core.protocol.display_name import DisplayNameError
from ogk_server.application.email_links import new_token
from ogk_server.application.login import MAX_FAILURES, SESSION_TTL, new_unknown_account_throttle
from ogk_server.application.password_rules import PasswordRuleError
from ogk_server.application.ports import EncryptedColumn
from ogk_server.application.signup import SIGNUP_TTL, ConfirmSignup, SignupLinkInvalid
from ogk_server.application.throttle import UnknownAccountThrottle
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.sessions import SessionIdService, hash_session_id
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import AuditLog, Parent, ParentSession, SignupRequest
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import func, select, update

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import HoldWriteLock, Seed

EMAIL = "lan@example.test"
GOOD_PW = "correct horse battery"  # test value, not a secret


class SpyHasher(PasswordService):
    """Cheap Argon2 parameters; counts ``hash`` calls."""

    def __init__(self) -> None:
        super().__init__(PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
        self.calls = 0

    async def hash(self, password: str) -> str:
        self.calls += 1
        return await super().hash(password)


@pytest.fixture
def hasher() -> EmailHasher:
    return EmailHasher(bytes(range(32)))


@pytest.fixture
def passwords() -> SpyHasher:
    return SpyHasher()


def _confirm(
    db: Database,
    clock: FixedClock,
    cipher: AesGcmFieldCipher,
    passwords: SpyHasher,
    unknown: UnknownAccountThrottle | None = None,
) -> ConfirmSignup:
    return ConfirmSignup(
        SqlUnitOfWork(db.sessions, clock),
        SqlUnitOfWork(db.read_sessions, clock, read_only=True),
        cipher,
        passwords,
        SessionIdService(),
        new_unknown_account_throttle(clock) if unknown is None else unknown,  # empty is falsy (__len__)
        clock,
    )


@pytest.fixture
def unknown(clock: FixedClock) -> UnknownAccountThrottle:
    return new_unknown_account_throttle(clock)


@pytest.fixture
def confirm(
    db: Database,
    clock: FixedClock,
    field_cipher: AesGcmFieldCipher,
    passwords: SpyHasher,
    unknown: UnknownAccountThrottle,
) -> ConfirmSignup:
    return _confirm(db, clock, field_cipher, passwords, unknown)


@pytest.fixture
def link(db: Database, clock: FixedClock, field_cipher: AesGcmFieldCipher, hasher: EmailHasher):  # type: ignore[no-untyped-def]
    """``await link(locale="vi")`` → the token of a fresh signup row for ``EMAIL``."""

    async def _make(locale: str = "vi", email: str = EMAIL) -> str:
        token, digest = new_token()
        row_id, now = uuid.uuid4(), clock.wall()
        async with SqlUnitOfWork(db.sessions, clock) as u:
            enc = field_cipher.encrypt(EncryptedColumn.SIGNUP_REQUEST_EMAIL, row_id, email)
            await u.signup_requests.add(row_id, hasher.hash(email), enc, locale, digest, now, now + SIGNUP_TTL)
            await u.commit()
        return token

    return _make


async def _count(db: Database, model: type) -> int:
    async with db.sessions() as s:
        return int(await s.scalar(select(func.count()).select_from(model)) or 0)


async def test_f5_signup_confirm_creates_parent_and_session(
    db: Database,
    confirm: ConfirmSignup,
    link,  # type: ignore[no-untyped-def]
    clock: FixedClock,
    field_cipher: AesGcmFieldCipher,
    hasher: EmailHasher,
    passwords: SpyHasher,
) -> None:
    token = await link(locale="en")
    result = await confirm(token, GOOD_PW, "Me\u0323")  # NFD input is stored as NFC
    async with db.sessions() as s:
        parent = (await s.scalars(select(Parent))).one()
        session = (await s.scalars(select(ParentSession))).one()
        row = (await s.scalars(select(SignupRequest))).one()
        audit = (await s.scalars(select(AuditLog))).one()
    assert (parent.email_hash, parent.locale, parent.role) == (hasher.hash(EMAIL), "en", "parent")
    assert field_cipher.decrypt(EncryptedColumn.PARENT_EMAIL, parent.id, parent.email_enc) == EMAIL
    assert field_cipher.decrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, parent.id, parent.account_name_enc) == "Mẹ"
    assert (await passwords.verify(parent.pw_hash, GOOD_PW))[0] is True
    assert (row.used_at, row.email_enc) == (clock.wall(), None)
    assert session.parent_id == parent.id and session.id_hash == hash_session_id(result.sid)
    assert session.csrf_secret == result.csrf_secret and session.expires_at == clock.wall() + SESSION_TTL
    assert (audit.action, audit.actor_role, audit.actor_id, audit.target, audit.ip) == (
        "parent.registered",
        "parent",
        parent.id,
        f"parent:{parent.id}",
        None,  # no IP of a new parent in the permanent, hash-chained log
    )
    assert audit.new_value == {"consent_accepted": True}  # T-123: ``/auth/register`` refused a request without it


async def test_f5_signup_token_single_use(db: Database, confirm: ConfirmSignup, link) -> None:  # type: ignore[no-untyped-def]
    token = await link()
    await confirm(token, GOOD_PW, "Mẹ")
    with pytest.raises(SignupLinkInvalid):
        await confirm(token, GOOD_PW, "Mẹ")
    assert await _count(db, Parent) == 1


async def test_signup_confirm_concurrent_claim(
    db: Database,
    clock: FixedClock,
    field_cipher: AesGcmFieldCipher,
    passwords: SpyHasher,
    link,  # type: ignore[no-untyped-def]
) -> None:
    token = await link()
    first, second = (_confirm(db, clock, field_cipher, passwords) for _ in range(2))
    results = await asyncio.gather(first(token, GOOD_PW, "Mẹ"), second(token, GOOD_PW, "Mẹ"), return_exceptions=True)
    assert sorted(type(r).__name__ for r in results) == ["LoggedIn", "SignupLinkInvalid"]
    assert await _count(db, Parent) == 1


async def test_f5_signup_token_expires_after_15_minutes(
    db: Database,
    confirm: ConfirmSignup,
    link,  # type: ignore[no-untyped-def]
    clock: FixedClock,
) -> None:
    early, late = await link(), await link(email="other@example.test")
    clock.advance(SIGNUP_TTL - timedelta(seconds=1))
    await confirm(early, GOOD_PW, "Mẹ")
    clock.advance(timedelta(seconds=2))
    with pytest.raises(SignupLinkInvalid):
        await confirm(late, GOOD_PW, "Bố")


@pytest.mark.parametrize("token", ["", "x", "A" * 43, "A" * 42 + "!", "A" * 256])
async def test_f5_signup_bad_token_is_generic(
    db: Database, confirm: ConfirmSignup, passwords: SpyHasher, token: str
) -> None:
    with pytest.raises(SignupLinkInvalid):
        await confirm(token, GOOD_PW, "Mẹ")
    assert passwords.calls == 0 and await _count(db, Parent) == 0


async def test_signup_confirm_bad_token_does_not_hash_or_lock(
    confirm: ConfirmSignup, passwords: SpyHasher, hold_write_lock: HoldWriteLock
) -> None:
    async with hold_write_lock():
        with pytest.raises(SignupLinkInvalid):
            await asyncio.wait_for(confirm(new_token()[0], GOOD_PW, "Mẹ"), timeout=2)
    assert passwords.calls == 0


@pytest.mark.parametrize(
    ("pw", "name", "error", "code"),
    [
        ("short", "Mẹ", PasswordRuleError, "password_length"),
        ("x" * 129, "Mẹ", PasswordRuleError, "password_length"),
        (EMAIL.upper(), "Mẹ", PasswordRuleError, "password_same"),
        ("Bố mẹ của An", "Bố mẹ của An", PasswordRuleError, "password_same"),
        (GOOD_PW, "OGK", DisplayNameError, "reserved"),
        (GOOD_PW, "Мẹ", DisplayNameError, "invalid"),
        (GOOD_PW, " ", DisplayNameError, "invalid"),
    ],
)
async def test_f5_signup_rejects_bad_input_before_hashing(
    db: Database,
    confirm: ConfirmSignup,
    link,  # type: ignore[no-untyped-def]
    passwords: SpyHasher,
    pw: str,
    name: str,
    error: type[Exception],
    code: str,
) -> None:
    token = await link()
    with pytest.raises(error) as caught:
        await confirm(token, pw, name)
    assert caught.value.code == code
    assert passwords.calls == 0
    await confirm(token, GOOD_PW, "Mẹ")  # the token stayed unused: the parent can correct the input


async def test_f5_signup_confirm_existing_account_is_generic(
    db: Database,
    confirm: ConfirmSignup,
    link,  # type: ignore[no-untyped-def]
    seed: Seed,
    hasher: EmailHasher,
) -> None:
    token = await link()
    family = await seed()  # e.g. created by the dev tool after the mail was sent
    async with db.sessions() as s, s.begin():
        await s.execute(update(Parent).where(Parent.id == family.parent_id).values(email_hash=hasher.hash(EMAIL)))
    with pytest.raises(SignupLinkInvalid):
        await confirm(token, GOOD_PW, "Mẹ")
    assert await _count(db, Parent) == 1 and await _count(db, ParentSession) == 0
    async with db.sessions() as s:
        row = (await s.scalars(select(SignupRequest))).one()
    assert row.used_at is None  # the whole transaction was rolled back


async def test_f5_signup_race_different_emails(
    db: Database,
    clock: FixedClock,
    field_cipher: AesGcmFieldCipher,
    passwords: SpyHasher,
    link,  # type: ignore[no-untyped-def]
) -> None:
    a, b = await link(email="a@example.test"), await link(email="b@example.test")
    first, second = (_confirm(db, clock, field_cipher, passwords) for _ in range(2))
    await asyncio.gather(first(a, GOOD_PW, "Mẹ"), second(b, GOOD_PW, "Bố"))
    assert await _count(db, Parent) == 2


async def test_signup_confirm_clears_the_unknown_email_lock(
    confirm: ConfirmSignup,
    link,  # type: ignore[no-untyped-def]
    unknown: UnknownAccountThrottle,
    hasher: EmailHasher,
) -> None:
    """Review #145: five wrong logins before the account existed must not lock the new account."""
    key = hasher.hash(EMAIL)
    for _ in range(MAX_FAILURES):
        unknown.record_failure(key)
    assert unknown.locked_for(key) > 0
    await confirm(await link(), GOOD_PW, "Mẹ")
    assert unknown.locked_for(key) == 0 and len(unknown) == 0


async def test_failed_signup_confirm_keeps_the_unknown_email_lock(
    confirm: ConfirmSignup,
    link,  # type: ignore[no-untyped-def]
    unknown: UnknownAccountThrottle,
    hasher: EmailHasher,
) -> None:
    key = hasher.hash(EMAIL)
    for _ in range(MAX_FAILURES):
        unknown.record_failure(key)
    await link()
    with pytest.raises(SignupLinkInvalid):
        await confirm("A" * 43, GOOD_PW, "Mẹ")
    assert unknown.locked_for(key) > 0


async def test_signup_link_that_expires_while_waiting_for_the_write_lock_is_refused(
    db: Database,
    confirm: ConfirmSignup,
    link,  # type: ignore[no-untyped-def]
    clock: FixedClock,
    hold_write_lock: HoldWriteLock,
) -> None:
    """Review #145 nit: ``now`` was read before ``BEGIN IMMEDIATE`` waited, so a link expired during the
    wait was still claimed. The clock is read once the lock is held."""
    token = await link()
    async with hold_write_lock():
        task = asyncio.create_task(confirm(token, GOOD_PW, "Mẹ"))
        await asyncio.sleep(0.3)  # hashed, now waiting for the lock
        assert not task.done()
        clock.advance(SIGNUP_TTL + timedelta(seconds=1))
    with pytest.raises(SignupLinkInvalid):
        await asyncio.wait_for(task, timeout=5)
    assert await _count(db, Parent) == 0


@pytest.mark.parametrize(("typed", "stored"), [(" Mẹ ", "Mẹ"), ("Mẹ’s family", "Mẹ's family"), ("Lan\u00a0", "Lan")])
async def test_signup_tidies_what_a_phone_keyboard_adds(
    db: Database,
    confirm: ConfirmSignup,
    link,  # type: ignore[no-untyped-def]
    field_cipher: AesGcmFieldCipher,
    typed: str,
    stored: str,
) -> None:
    """Review #145 nit: a trailing space and the iOS curly apostrophe were refused."""
    await confirm(await link(), GOOD_PW, typed)
    async with db.sessions() as s:
        parent = (await s.scalars(select(Parent))).one()
    assert field_cipher.decrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, parent.id, parent.account_name_enc) == stored
