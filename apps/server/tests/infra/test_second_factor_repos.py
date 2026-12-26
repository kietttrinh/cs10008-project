"""SQL side of two-step verification: its counter, used steps, pending sessions, recovery codes (T-099).

Owner: SV-Server · Task: T-099
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, ParentRecord
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.uow import SqlUnitOfWork

if TYPE_CHECKING:
    from conftest import Seed

LOCK = timedelta(minutes=15)
OLD, NEW, OTHER = "1" * 64, "2" * 64, "3" * 64


@pytest.fixture
def uow(db: Database, clock: FixedClock) -> SqlUnitOfWork:
    return SqlUnitOfWork(db.sessions, clock)


@pytest.fixture
async def pid(seed: Seed) -> uuid.UUID:
    return (await seed()).parent_id


async def _enable(uow: SqlUnitOfWork, pid: uuid.UUID, clock: FixedClock, step: int = 100) -> bool:
    async with uow as u:
        done = await u.parents.enable_totp(pid, "sealed", step, clock.wall())
        await u.commit()
    return done


async def _record(uow: SqlUnitOfWork, pid: uuid.UUID) -> ParentRecord:
    async with uow as u:
        return await u.parents.get(Actor.parent(pid))


async def _add(uow: SqlUnitOfWork, pid: uuid.UUID, clock: FixedClock, id_hash: str, *, pending: bool) -> bool:
    async with uow as u:
        expires = clock.wall() + timedelta(minutes=5)
        added = await u.sessions.add_if_hash_matches(
            pid, "x", id_hash, expires, "csrf", now=clock.wall(), mfa_pending=pending
        )
        await u.commit()
    return added


async def test_f5_enable_once_then_disable_clears_everything(
    uow: SqlUnitOfWork, pid: uuid.UUID, clock: FixedClock
) -> None:
    assert await _enable(uow, pid, clock)
    assert not await _enable(uow, pid, clock, step=200)
    on = await _record(uow, pid)
    assert (on.totp_enabled, on.totp_secret_enc, on.totp_last_step, on.totp_enabled_at) == (
        True,
        "sealed",
        100,
        clock.wall(),
    )
    assert "sealed" not in repr(on)
    async with uow as u:
        await u.parents.record_totp_failure(pid, clock.wall(), 1, LOCK)
        assert await u.parents.disable_totp(pid)
        assert not await u.parents.disable_totp(pid)
        await u.commit()
    off = await _record(uow, pid)
    assert (off.totp_enabled, off.totp_last_step, off.totp_enabled_at, off.totp_locked_until) == (
        False,
        None,
        None,
        None,
    )


async def test_f5_totp_lock_is_separate_from_the_password_lock(
    uow: SqlUnitOfWork, pid: uuid.UUID, clock: FixedClock
) -> None:
    async with uow as u:
        results = [await u.parents.record_totp_failure(pid, clock.wall(), 5, LOCK) for _ in range(5)]
        await u.commit()
    until = clock.wall() + LOCK
    assert results == [None] * 4 + [until]
    record = await _record(uow, pid)
    assert (record.totp_locked_until, record.locked_until, record.failed_logins) == (until, None, 0)
    async with uow as u:
        await u.parents.reset_failures(pid)  # what a login or a password reset does
        await u.parents.unlock(pid, Actor.system())
        await u.commit()
    assert (await _record(uow, pid)).totp_locked_until == until
    async with uow as u:
        await u.parents.reset_totp_failures(pid)
        await u.commit()
    assert (await _record(uow, pid)).totp_locked_until is None


async def test_f5_a_time_step_is_used_once_and_only_forward(
    uow: SqlUnitOfWork, pid: uuid.UUID, clock: FixedClock
) -> None:
    await _enable(uow, pid, clock, step=100)
    async with uow as u:
        used = [await u.parents.use_totp_step(pid, step) for step in (99, 100, 101, 101, 100, 102)]
    assert used == [False, False, True, False, False, True]


async def test_f5_pending_needs_totp_and_a_full_session_needs_none(
    uow: SqlUnitOfWork, pid: uuid.UUID, clock: FixedClock
) -> None:
    assert not await _add(uow, pid, clock, OLD, pending=True)
    assert await _add(uow, pid, clock, OTHER, pending=False)
    await _enable(uow, pid, clock)  # turned on while a login was in flight
    assert not await _add(uow, pid, clock, NEW, pending=False)
    assert await _add(uow, pid, clock, OLD, pending=True)


async def test_f5_pending_step_is_no_session_and_is_promoted_once(
    uow: SqlUnitOfWork, pid: uuid.UUID, clock: FixedClock
) -> None:
    await _enable(uow, pid, clock)
    await _add(uow, pid, clock, OLD, pending=True)
    now, later = clock.wall(), clock.wall() + timedelta(hours=12)
    async with uow as u:
        assert await u.sessions.get(OLD) is None
        assert await u.sessions.get_pending(OLD, now) is not None
        assert await u.sessions.promote(OLD, NEW, "fresh", later, now=now)
        assert not await u.sessions.promote(OLD, OTHER, "fresh", later, now=now)
        assert await u.sessions.get(OLD) is None
        promoted = await u.sessions.get(NEW)
        assert promoted is not None
        assert (promoted.parent_id, promoted.csrf_secret, promoted.expires_at) == (pid, "fresh", later)


async def test_f5_expired_pending_step_is_gone(uow: SqlUnitOfWork, pid: uuid.UUID, clock: FixedClock) -> None:
    await _enable(uow, pid, clock)
    await _add(uow, pid, clock, OLD, pending=True)
    clock.advance(timedelta(minutes=5))
    async with uow as u:
        assert await u.sessions.get_pending(OLD, clock.wall()) is None
        assert not await u.sessions.promote(OLD, NEW, "c", clock.wall() + LOCK, now=clock.wall())


async def test_f5_delete_others_keeps_one_session(uow: SqlUnitOfWork, pid: uuid.UUID, clock: FixedClock) -> None:
    await _add(uow, pid, clock, OLD, pending=False)
    await _add(uow, pid, clock, OTHER, pending=False)
    async with uow as u:
        assert await u.sessions.delete_others_of(pid, OLD) == 1
        assert await u.sessions.get(OLD) is not None
        assert await u.sessions.get(OTHER) is None


async def test_f5_recovery_codes_are_single_use_replaced_and_per_parent(uow: SqlUnitOfWork, seed: Seed) -> None:
    mine, other = (await seed()).parent_id, (await seed()).parent_id
    async with uow as u:
        await u.recovery_codes.replace_all(mine, ["a" * 64, "b" * 64])
        await u.recovery_codes.replace_all(other, ["c" * 64])
        assert not await u.recovery_codes.use(mine, "c" * 64)
        assert await u.recovery_codes.use(mine, "a" * 64)
        assert not await u.recovery_codes.use(mine, "a" * 64)
        assert await u.recovery_codes.count(mine) == 1
        await u.recovery_codes.replace_all(mine, ["d" * 64])
        assert not await u.recovery_codes.use(mine, "b" * 64)
        await u.recovery_codes.replace_all(mine, [])
        assert (await u.recovery_codes.count(mine), await u.recovery_codes.count(other)) == (0, 1)
