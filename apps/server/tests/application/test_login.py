"""PasswordLogin, CurrentSession, Logout against a real SQLite unit of work (spec T-050 §2).

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from argon2 import PasswordHasher
from ogk_server.application.login import (
    AccountLocked,
    CurrentSession,
    InvalidCredentials,
    LoggedIn,
    Logout,
    MfaRequired,
    NotAuthenticated,
    PasswordLogin,
    new_unknown_account_throttle,
)
from ogk_server.application.throttle import UnknownAccountThrottle
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.sessions import SessionIdService
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import Parent, ParentSession
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select, update

if TYPE_CHECKING:
    from conftest import Seed

EMAIL = "lan@ogk.example"
RIGHT_PW = "correct horse battery"  # test-only
HASHER = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
EMAILS = EmailHasher(b"\x07" * 32)


class SpyPasswords(PasswordService):
    """The real service with cheap parameters, counting what login asked for."""

    def __init__(self) -> None:
        super().__init__(HASHER)
        self.verified = 0
        self.dummies = 0

    async def verify(self, stored: str, password: str) -> tuple[bool, str | None]:
        self.verified += 1
        return await super().verify(stored, password)

    async def verify_dummy(self, password: str) -> None:
        self.dummies += 1
        await super().verify_dummy(password)


@pytest.fixture
def passwords() -> SpyPasswords:
    return SpyPasswords()


@pytest.fixture
def throttle(clock: FixedClock) -> UnknownAccountThrottle:
    return new_unknown_account_throttle(clock)


@pytest.fixture
def login(db: Database, clock: FixedClock, passwords: SpyPasswords, throttle: UnknownAccountThrottle) -> PasswordLogin:
    return _login(db, clock, passwords, throttle)


def _login(
    db: Database, clock: FixedClock, passwords: PasswordService, throttle: UnknownAccountThrottle
) -> PasswordLogin:
    uow, reader = SqlUnitOfWork(db.sessions, clock), SqlUnitOfWork(db.read_sessions, clock, read_only=True)
    return PasswordLogin(uow, reader, passwords, EMAILS, SessionIdService(), throttle, clock)


@pytest.fixture
def current(db: Database, clock: FixedClock) -> CurrentSession:
    reader = SqlUnitOfWork(db.read_sessions, clock, read_only=True)
    return CurrentSession(SqlUnitOfWork(db.sessions, clock), reader, SessionIdService(), clock)


@pytest.fixture
async def parent_id(db: Database, seed: Seed) -> uuid.UUID:
    """The seeded parent, given EMAIL and RIGHT_PW."""
    family = await seed()
    await _set(db, family.parent_id, email_hash=EMAILS.hash(EMAIL), pw_hash=HASHER.hash(RIGHT_PW))
    return family.parent_id


async def _set(db: Database, parent_id: uuid.UUID, **values: object) -> None:
    async with db.sessions() as session, session.begin():
        await session.execute(update(Parent).where(Parent.id == parent_id).values(**values))


async def _parent(db: Database, parent_id: uuid.UUID) -> Parent:
    async with db.sessions() as session:
        return (await session.scalars(select(Parent).where(Parent.id == parent_id))).one()


async def _sessions(db: Database) -> list[ParentSession]:
    async with db.sessions() as session:
        return list((await session.scalars(select(ParentSession))).all())


async def _fail_times(login: PasswordLogin, n: int, email: str = EMAIL) -> None:
    for _ in range(n):
        with pytest.raises(InvalidCredentials):
            await login(email, "wrong password")


async def _lock(login: PasswordLogin, email: str = EMAIL) -> None:
    """Five wrong passwords: four 401s, then the fifth sets the lock and already answers 423."""
    await _fail_times(login, 4, email)
    with pytest.raises(AccountLocked) as locked:
        await login(email, "wrong password")
    assert locked.value.retry_after == 15 * 60


# --- PasswordLogin ---------------------------------------------------------------------------


async def test_f5_login_creates_a_12h_session_storing_only_hashes(
    db: Database, clock: FixedClock, login: PasswordLogin, parent_id: uuid.UUID
) -> None:
    result = await login(" Lan@OGK.example ", RIGHT_PW)  # any spelling of the email
    assert isinstance(result, LoggedIn)
    (row,) = await _sessions(db)
    assert row.id_hash == hashlib.sha256(result.sid.encode()).hexdigest()
    assert (row.parent_id, row.expires_at, row.csrf_secret) == (
        parent_id,
        clock.wall() + timedelta(hours=12),
        result.csrf_secret,
    )
    assert result.sid not in repr(result)


async def test_f5_success_resets_the_failure_counter(db: Database, login: PasswordLogin, parent_id: uuid.UUID) -> None:
    await _fail_times(login, 4)
    assert (await _parent(db, parent_id)).failed_logins == 4
    await login(EMAIL, RIGHT_PW)
    assert (await _parent(db, parent_id)).failed_logins == 0


async def test_f5_unknown_email_and_wrong_password_look_the_same(
    db: Database, login: PasswordLogin, passwords: SpyPasswords, parent_id: uuid.UUID
) -> None:
    """Same exception, and Argon2 runs on both paths (a dummy hash for the unknown email)."""
    with pytest.raises(InvalidCredentials) as wrong:
        await login(EMAIL, "wrong password")
    with pytest.raises(InvalidCredentials) as unknown:
        await login("nobody@ogk.example", RIGHT_PW)
    assert str(wrong.value) == str(unknown.value)
    assert (passwords.verified, passwords.dummies) == (1, 1)
    assert await _sessions(db) == []


async def test_f5_admin_role_row_cannot_log_in(
    db: Database, login: PasswordLogin, passwords: SpyPasswords, parent_id: uuid.UUID
) -> None:
    """The schema still allows role = 'admin' (written by hand): login refuses it like a wrong password."""
    await _set(db, parent_id, role="admin")
    with pytest.raises(InvalidCredentials):
        await login(EMAIL, RIGHT_PW)
    assert (passwords.verified, passwords.dummies) == (0, 1)
    assert await _sessions(db) == []


async def test_f5_lockout_after_5_failures_even_with_right_password(
    db: Database, clock: FixedClock, login: PasswordLogin, passwords: SpyPasswords, parent_id: uuid.UUID
) -> None:
    await _lock(login)
    verified = passwords.verified
    with pytest.raises(AccountLocked) as locked:
        await login(EMAIL, RIGHT_PW)
    assert locked.value.retry_after == 15 * 60
    assert passwords.verified == verified  # the password is not even checked while locked
    clock.advance(timedelta(minutes=10))
    with pytest.raises(AccountLocked) as locked:
        await login(EMAIL, RIGHT_PW)
    assert locked.value.retry_after == 5 * 60


async def test_f5_lock_ends_after_15_minutes_with_5_new_attempts(
    db: Database, clock: FixedClock, login: PasswordLogin, parent_id: uuid.UUID
) -> None:
    await _lock(login)
    clock.advance(timedelta(minutes=15))
    await _fail_times(login, 4)  # a new count: four more do not lock
    assert isinstance(await login(EMAIL, RIGHT_PW), LoggedIn)


async def test_f5_unknown_email_locks_like_a_real_one(login: PasswordLogin, parent_id: uuid.UUID) -> None:
    await _lock(login, "nobody@ogk.example")
    with pytest.raises(AccountLocked) as locked:
        await login("nobody@ogk.example", RIGHT_PW)
    assert locked.value.retry_after == 15 * 60


class LockDuringVerify(PasswordService):
    """A burst: other guesses lock the account while this one is being verified."""

    def __init__(self, db: Database, parent_id: uuid.UUID, clock: FixedClock) -> None:
        super().__init__(HASHER)
        self._db, self._parent_id, self._clock = db, parent_id, clock

    async def verify(self, stored: str, password: str) -> tuple[bool, str | None]:
        result = await super().verify(stored, password)
        await _set(self._db, self._parent_id, failed_logins=0, locked_until=self._clock.wall() + timedelta(minutes=15))
        return result


@pytest.mark.parametrize("password", [RIGHT_PW, "wrong password"])
async def test_f5_guesses_past_the_lock_check_all_get_423_and_no_session(
    db: Database, clock: FixedClock, throttle: UnknownAccountThrottle, parent_id: uuid.UUID, password: str
) -> None:
    """Security review M1: the lock set during the burst wins, and right and wrong guesses look the same."""
    login = _login(db, clock, LockDuringVerify(db, parent_id, clock), throttle)
    with pytest.raises(AccountLocked) as locked:
        await login(EMAIL, password)
    assert locked.value.retry_after == 15 * 60
    assert await _sessions(db) == []
    assert (await _parent(db, parent_id)).failed_logins == 0  # the lock was neither counted on nor extended


async def test_f5_weaker_hash_is_replaced_at_login(
    db: Database, clock: FixedClock, throttle: UnknownAccountThrottle, parent_id: uuid.UUID
) -> None:
    stronger = PasswordService(PasswordHasher(time_cost=2, memory_cost=16, parallelism=1))
    await _login(db, clock, stronger, throttle)(EMAIL, RIGHT_PW)
    assert (await _parent(db, parent_id)).pw_hash.startswith("$argon2id$v=19$m=16,t=2,p=1$")


async def test_f5_login_issues_a_new_session_id_and_drops_expired_sessions(
    db: Database, clock: FixedClock, login: PasswordLogin, parent_id: uuid.UUID
) -> None:
    first = await login(EMAIL, RIGHT_PW)
    clock.advance(timedelta(hours=12))
    second = await login(EMAIL, RIGHT_PW)
    assert first.sid != second.sid and first.csrf_secret != second.csrf_secret
    (row,) = await _sessions(db)  # the expired first session is gone
    assert row.id_hash == hashlib.sha256(second.sid.encode()).hexdigest()


async def test_reset_blocks_inflight_login_session(
    db: Database, clock: FixedClock, throttle: UnknownAccountThrottle, parent_id: uuid.UUID
) -> None:
    """Spec T-085 §3.14: a password reset commits between the verification and the session insert."""

    class ResetDuringVerify(PasswordService):
        async def verify(self, stored: str, password: str) -> tuple[bool, str | None]:
            result = await super().verify(stored, password)
            async with SqlUnitOfWork(db.sessions, clock) as u:
                await u.parents.set_pw_hash(parent_id, HASHER.hash("a brand new password"))
                await u.commit()
            return result

    with pytest.raises(InvalidCredentials):
        await _login(db, clock, ResetDuringVerify(HASHER), throttle)(EMAIL, RIGHT_PW)
    assert await _sessions(db) == []


async def test_f5_totp_account_gets_a_pending_step_not_a_session(
    db: Database, login: PasswordLogin, current: CurrentSession, clock: FixedClock, parent_id: uuid.UUID
) -> None:
    await _set(db, parent_id, totp_secret_enc="sealed", totp_failures=3, failed_logins=2)
    result = await login(EMAIL, RIGHT_PW)
    assert isinstance(result, MfaRequired)
    assert result.ticket not in repr(result)
    (row,) = await _sessions(db)
    assert row.mfa_pending
    assert row.expires_at == clock.wall() + timedelta(minutes=5)
    with pytest.raises(NotAuthenticated):
        await current(result.ticket)
    parent = await _parent(db, parent_id)
    assert (parent.failed_logins, parent.totp_failures) == (0, 3)  # the password never clears the TOTP counter


async def test_f5_totp_turned_on_while_a_login_is_in_flight(
    db: Database, clock: FixedClock, throttle: UnknownAccountThrottle, parent_id: uuid.UUID
) -> None:
    class EnableDuringVerify(PasswordService):
        async def verify(self, stored: str, password: str) -> tuple[bool, str | None]:
            result = await super().verify(stored, password)
            await _set(db, parent_id, totp_secret_enc="sealed")
            return result

    with pytest.raises(InvalidCredentials):
        await _login(db, clock, EnableDuringVerify(HASHER), throttle)(EMAIL, RIGHT_PW)
    assert await _sessions(db) == []


# --- CurrentSession / Logout -----------------------------------------------------------------


async def test_current_session_gives_the_parent_and_the_csrf_secret(
    login: PasswordLogin, current: CurrentSession, parent_id: uuid.UUID
) -> None:
    result = await login(EMAIL, RIGHT_PW)
    context = await current(result.sid)
    assert context.parent.id == parent_id
    assert context.session.csrf_secret == result.csrf_secret


@pytest.mark.parametrize("sid", [None, "", "not-a-session"])
async def test_no_or_unknown_cookie_is_not_authenticated(current: CurrentSession, sid: str | None) -> None:
    with pytest.raises(NotAuthenticated):
        await current(sid)


async def test_f5_session_expires_after_12h_and_the_row_is_deleted(
    db: Database, clock: FixedClock, login: PasswordLogin, current: CurrentSession, parent_id: uuid.UUID
) -> None:
    result = await login(EMAIL, RIGHT_PW)
    clock.advance(timedelta(hours=12) - timedelta(seconds=1))
    await current(result.sid)
    clock.advance(timedelta(seconds=1))
    with pytest.raises(NotAuthenticated):
        await current(result.sid)
    assert await _sessions(db) == []


async def test_session_of_a_non_parent_account_is_refused(
    db: Database, login: PasswordLogin, current: CurrentSession, parent_id: uuid.UUID
) -> None:
    result = await login(EMAIL, RIGHT_PW)
    await _set(db, parent_id, role="admin")
    with pytest.raises(NotAuthenticated):
        await current(result.sid)


async def test_f5_logout_kills_the_session_server_side(
    db: Database, clock: FixedClock, login: PasswordLogin, current: CurrentSession, parent_id: uuid.UUID
) -> None:
    result = await login(EMAIL, RIGHT_PW)
    await Logout(SqlUnitOfWork(db.sessions, clock), SessionIdService())(result.sid)
    assert await _sessions(db) == []
    with pytest.raises(NotAuthenticated):
        await current(result.sid)  # the old cookie replayed
