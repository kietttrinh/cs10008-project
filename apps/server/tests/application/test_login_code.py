"""SecondFactor and ConfirmLoginCode on a real SQLite unit of work (spec T-099 §2.2).

Owner: SV-Server · Task: T-099
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pyotp
import pytest
from ogk_server.application.login import AccountLocked, LoggedIn
from ogk_server.application.login_code import ConfirmLoginCode, LoginCodeInvalid, MfaSessionExpired
from ogk_server.application.ports import EncryptedColumn
from ogk_server.application.recovery_codes import recovery_code_hash
from ogk_server.application.second_factor import SecondFactor
from ogk_server.auth.sessions import SessionIdService, hash_session_id
from ogk_server.auth.totp import TotpService
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import Parent, ParentSession, RecoveryCode
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import func, select, update

if TYPE_CHECKING:
    from conftest import Seed

SECRET = pyotp.random_base32(32)
RECOVERY = "7K2M-Q9XD-4RTA-W8HN"
TICKET = "ticket-of-the-pending-step"


@pytest.fixture
def confirm(db: Database, clock: FixedClock, field_cipher: AesGcmFieldCipher) -> ConfirmLoginCode:
    second_factor = SecondFactor(TotpService(), field_cipher, clock)
    return ConfirmLoginCode(SqlUnitOfWork(db.sessions, clock), second_factor, SessionIdService(), clock)


@pytest.fixture
async def pid(db: Database, seed: Seed, clock: FixedClock, field_cipher: AesGcmFieldCipher) -> uuid.UUID:
    """A parent with TOTP on, one recovery code and one pending login."""
    parent_id = (await seed()).parent_id
    sealed = field_cipher.encrypt(EncryptedColumn.PARENT_TOTP, parent_id, SECRET)
    async with SqlUnitOfWork(db.sessions, clock) as u:
        await u.parents.enable_totp(parent_id, sealed, int(clock.wall().timestamp()) // 30 - 10, clock.wall())
        await u.recovery_codes.replace_all(parent_id, [recovery_code_hash(RECOVERY)])
        await u.commit()
    await _pend(db, clock, parent_id)
    return parent_id


async def _pend(db: Database, clock: FixedClock, parent_id: uuid.UUID, ticket: str = TICKET) -> None:
    async with SqlUnitOfWork(db.sessions, clock) as u:
        expires = clock.wall() + timedelta(minutes=5)
        assert await u.sessions.add_if_hash_matches(
            parent_id, "x", hash_session_id(ticket), expires, "c", now=clock.wall(), mfa_pending=True
        )
        await u.commit()


def _code(clock: FixedClock, offset: int = 0) -> str:
    return pyotp.TOTP(SECRET).generate_otp(int(clock.wall().timestamp()) // 30 + offset)


def _wrong(clock: FixedClock) -> str:
    near = {_code(clock, i) for i in range(-2, 3)}
    return next(code for code in (f"{n:06}" for n in range(10)) if code not in near)


async def _sessions(db: Database) -> list[ParentSession]:
    async with db.sessions() as s:
        return list(await s.scalars(select(ParentSession)))


async def _parent(db: Database, pid: uuid.UUID) -> Parent:
    async with db.sessions() as s:
        return await s.get_one(Parent, pid)


async def test_f5_right_code_gives_a_new_full_session(
    db: Database, clock: FixedClock, confirm: ConfirmLoginCode, pid: uuid.UUID
) -> None:
    result = await confirm(TICKET, _code(clock))
    assert isinstance(result, LoggedIn)
    assert result.sid != TICKET
    (row,) = await _sessions(db)
    assert (row.id_hash, row.mfa_pending) == (hash_session_id(result.sid), False)
    assert row.expires_at == clock.wall() + timedelta(hours=12)
    with pytest.raises(MfaSessionExpired):  # the ticket is spent
        await confirm(TICKET, _code(clock, 1))


async def test_f5_a_used_code_is_refused(
    db: Database, clock: FixedClock, confirm: ConfirmLoginCode, pid: uuid.UUID
) -> None:
    code = _code(clock)
    await confirm(TICKET, code)
    await _pend(db, clock, pid)
    with pytest.raises(LoginCodeInvalid):
        await confirm(TICKET, code)
    with pytest.raises(LoginCodeInvalid):  # an older step, still inside the window
        await confirm(TICKET, _code(clock, -1))
    await confirm(TICKET, _code(clock, 1))


async def test_f5_recovery_code_works_once(
    db: Database, clock: FixedClock, confirm: ConfirmLoginCode, pid: uuid.UUID
) -> None:
    await confirm(TICKET, RECOVERY.lower().replace("-", " "))
    async with db.sessions() as s:
        assert await s.scalar(select(func.count()).select_from(RecoveryCode)) == 0
    await _pend(db, clock, pid)
    with pytest.raises(LoginCodeInvalid):
        await confirm(TICKET, RECOVERY)


async def test_f5_five_wrong_codes_lock_both_kinds_for_15_minutes(
    db: Database, clock: FixedClock, confirm: ConfirmLoginCode, pid: uuid.UUID
) -> None:
    for wrong in (_wrong(clock), "0000-0000-0000-0000", _wrong(clock), "not a code"):
        with pytest.raises(LoginCodeInvalid):
            await confirm(TICKET, wrong)
    with pytest.raises(AccountLocked) as locked:
        await confirm(TICKET, _wrong(clock))
    assert locked.value.retry_after == 900
    for right in (_code(clock), RECOVERY):
        with pytest.raises(AccountLocked):
            await confirm(TICKET, right)
    parent = await _parent(db, pid)
    assert (parent.failed_logins, parent.locked_until) == (0, None)
    clock.advance(timedelta(minutes=15))
    await _pend(db, clock, pid, "second-ticket")
    await confirm("second-ticket", RECOVERY)
    parent = await _parent(db, pid)
    assert (parent.totp_failures, parent.totp_locked_until) == (0, None)


async def test_f5_right_code_clears_the_counter(
    db: Database, clock: FixedClock, confirm: ConfirmLoginCode, pid: uuid.UUID
) -> None:
    for _ in range(4):
        with pytest.raises(LoginCodeInvalid):
            await confirm(TICKET, _wrong(clock))
    assert (await _parent(db, pid)).totp_failures == 4
    await confirm(TICKET, _code(clock))
    assert (await _parent(db, pid)).totp_failures == 0


@pytest.mark.parametrize("ticket", [None, "", "unknown"])
async def test_f5_no_pending_step(clock: FixedClock, confirm: ConfirmLoginCode, ticket: str | None) -> None:
    with pytest.raises(MfaSessionExpired):
        await confirm(ticket, "123456")


@pytest.mark.parametrize("reason", ["expired", "reset", "disabled", "deletion"])
async def test_f5_pending_step_is_void(
    db: Database, clock: FixedClock, confirm: ConfirmLoginCode, pid: uuid.UUID, reason: str
) -> None:
    if reason == "expired":
        clock.advance(timedelta(minutes=5))
    elif reason == "reset":  # what ConfirmPasswordReset does (spec T-085 §3.14)
        async with SqlUnitOfWork(db.sessions, clock) as u:
            await u.sessions.delete_all_of(pid)
            await u.commit()
    else:
        change = {"totp_secret_enc": None} if reason == "disabled" else {"deletion_requested_at": clock.wall()}
        async with db.sessions() as s, s.begin():
            await s.execute(update(Parent).where(Parent.id == pid).values(**change))
    with pytest.raises(MfaSessionExpired):
        await confirm(TICKET, RECOVERY)
    async with db.sessions() as s:
        assert await s.scalar(select(func.count()).select_from(RecoveryCode)) == 1  # nothing was used up
