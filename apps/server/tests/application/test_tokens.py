"""RefreshDeviceTokens: single-use rotation in one family; reuse revokes family + device (S7).

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.protocol.messages import TokenPair
from ogk_server.application.ports import RefreshTokenRecord
from ogk_server.application.tokens import PURGE_BATCH, InvalidRefresh, RefreshDeviceTokens, issue_token_pair
from ogk_server.auth.device_tokens import DeviceTokenService
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device, RefreshToken
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from sqlalchemy import select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, HoldWriteLock, Seed

IP = "203.0.113.7"


@pytest.fixture
def tokens(clock: FixedClock) -> DeviceTokenService:
    return DeviceTokenService(SigningKey("tok-2026-11", Ed25519PrivateKey.generate()), clock)


def _reader(db: Database, clock: FixedClock) -> SqlUnitOfWork:
    return SqlUnitOfWork(db.read_sessions, clock, read_only=True)


def _reader_seeing(record: RefreshTokenRecord) -> MagicMock:
    """A read-only unit of work whose first look finds ``record``."""
    reader = MagicMock()
    reader.__aenter__ = AsyncMock(return_value=reader)
    reader.__aexit__ = AsyncMock(return_value=None)
    reader.refresh_tokens.get = AsyncMock(return_value=record)
    return reader


@pytest.fixture
def refresh(db: Database, tokens: DeviceTokenService, clock: FixedClock) -> RefreshDeviceTokens:
    return RefreshDeviceTokens(SqlUnitOfWork(db.sessions, clock), tokens, clock, reader=_reader(db, clock))


@pytest.fixture
async def paired(seed: Seed) -> Family:
    return await seed()


async def _first_pair(db: Database, tokens: DeviceTokenService, clock: FixedClock, family: Family) -> TokenPair:
    """What /enroll will do: a new token family for a freshly paired device."""
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        pair = await issue_token_pair(uow, tokens, clock, family.device_id, uuid.uuid4())
        await uow.commit()
    return pair


async def _device_status(db: Database, device_id: uuid.UUID) -> str:
    async with db.sessions() as session:
        return (await session.get_one(Device, device_id)).status


async def _audit(db: Database) -> list[AuditLog]:
    async with db.sessions() as session:
        return list((await session.scalars(select(AuditLog).order_by(AuditLog.seq))).all())


async def _token_rows(db: Database) -> list[RefreshToken]:
    async with db.sessions() as session:
        return list((await session.scalars(select(RefreshToken))).all())


# --- rotation --------------------------------------------------------------------------------


async def test_f4_5_refresh_rotates_within_family(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, refresh: RefreshDeviceTokens, paired: Family
) -> None:
    first = await _first_pair(db, tokens, clock, paired)
    second = await refresh(first.refresh_token, IP)
    assert second.refresh_token != first.refresh_token
    assert tokens.verify_access(second.access_token) == paired.device_id
    assert (second.access_expires_in, second.refresh_expires_in) == (900, 30 * 24 * 3600)
    rows = {row.token_hash: row for row in await _token_rows(db)}
    old, new = rows[tokens.hash_refresh(first.refresh_token)], rows[tokens.hash_refresh(second.refresh_token)]
    assert (old.used, new.used) == (True, False)
    assert old.family_id == new.family_id
    assert new.expires_at == clock.wall() + timedelta(days=30)


async def test_f4_5_each_new_refresh_token_works_once(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, refresh: RefreshDeviceTokens, paired: Family
) -> None:
    pair = await _first_pair(db, tokens, clock, paired)
    for _ in range(3):
        clock.advance(timedelta(minutes=15))
        pair = await refresh(pair.refresh_token, IP)
    assert await _device_status(db, paired.device_id) == "active"


async def test_f4_5_refresh_valid_until_its_expiry(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, refresh: RefreshDeviceTokens, paired: Family
) -> None:
    first = await _first_pair(db, tokens, clock, paired)
    clock.advance(timedelta(days=30) - timedelta(seconds=1))
    await refresh(first.refresh_token, IP)


# --- S7: reuse -------------------------------------------------------------------------------


async def test_s7_refresh_reuse_revokes_family_and_device(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, refresh: RefreshDeviceTokens, paired: Family
) -> None:
    """The agent rotated R0 → R1; a thief replays R0: both holders lose access, the event is audited."""
    r0 = await _first_pair(db, tokens, clock, paired)
    r1 = await refresh(r0.refresh_token, IP)
    with pytest.raises(InvalidRefresh):
        await refresh(r0.refresh_token, "198.51.100.9")
    with pytest.raises(InvalidRefresh):
        await refresh(r1.refresh_token, IP)  # the whole family is dead
    assert await _device_status(db, paired.device_id) == "revoked"
    assert all(row.used for row in await _token_rows(db))
    (event,) = await _audit(db)
    assert (event.action, event.actor_role, event.actor_id) == ("token_reuse_detected", "system", None)
    assert (event.target, event.ip) == (f"device:{paired.device_id}", "198.51.100.9")


async def test_s7_thief_first_is_caught_too(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, refresh: RefreshDeviceTokens, paired: Family
) -> None:
    """Whoever comes second reveals the copy; the server cannot tell who is real, so both are cut."""
    r0 = await _first_pair(db, tokens, clock, paired)
    thief = await refresh(r0.refresh_token, "198.51.100.9")
    with pytest.raises(InvalidRefresh):
        await refresh(r0.refresh_token, IP)  # the real agent, a little later
    with pytest.raises(InvalidRefresh):
        await refresh(thief.refresh_token, "198.51.100.9")
    assert await _device_status(db, paired.device_id) == "revoked"


async def test_s7_replaying_again_and_again_is_audited_once(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, refresh: RefreshDeviceTokens, paired: Family
) -> None:
    """A replay loop must not flood the audit log."""
    r0 = await _first_pair(db, tokens, clock, paired)
    await refresh(r0.refresh_token, IP)
    for _ in range(5):
        with pytest.raises(InvalidRefresh):
            await refresh(r0.refresh_token, "198.51.100.9")
    assert len(await _audit(db)) == 1


# --- plain 401, no side effects --------------------------------------------------------------


async def test_f4_5_refresh_expired_or_unknown_is_401(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, refresh: RefreshDeviceTokens, paired: Family
) -> None:
    """An expired token cannot be used to knock out a healthy device: no revocation, no audit."""
    first = await _first_pair(db, tokens, clock, paired)
    with pytest.raises(InvalidRefresh):
        await refresh(tokens.new_refresh()[0], IP)  # never issued
    clock.advance(timedelta(days=30))
    with pytest.raises(InvalidRefresh):
        await refresh(first.refresh_token, IP)
    assert await _device_status(db, paired.device_id) == "active"
    assert await _audit(db) == []


async def test_f4_5_refresh_of_a_revoked_device_is_401(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, refresh: RefreshDeviceTokens, seed: Seed
) -> None:
    family = await seed(device_status="revoked")
    first = await _first_pair(db, tokens, clock, family)
    with pytest.raises(InvalidRefresh):
        await refresh(first.refresh_token, IP)
    assert not any(row.used for row in await _token_rows(db))  # rolled back, nothing consumed
    assert await _audit(db) == []


async def test_f4_5_every_refresh_failure_looks_the_same(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, refresh: RefreshDeviceTokens, paired: Family
) -> None:
    """Unknown, expired, reused, revoked: one code, so a thief learns nothing (spec §2)."""
    r0 = await _first_pair(db, tokens, clock, paired)
    await refresh(r0.refresh_token, IP)
    errors = []
    for token in (tokens.new_refresh()[0], r0.refresh_token):
        with pytest.raises(InvalidRefresh) as caught:
            await refresh(token, IP)
        errors.append(str(caught.value))
    assert errors == ["invalid_refresh", "invalid_refresh"]


async def test_f4_5_refresh_tokens_are_stored_only_as_hashes(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, refresh: RefreshDeviceTokens, paired: Family
) -> None:
    first = await _first_pair(db, tokens, clock, paired)
    second = await refresh(first.refresh_token, IP)
    stored = {row.token_hash for row in await _token_rows(db)}
    assert stored == {tokens.hash_refresh(first.refresh_token), tokens.hash_refresh(second.refresh_token)}
    assert first.refresh_token not in stored and second.refresh_token not in stored


async def test_s7_two_concurrent_refreshes_of_one_token(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, paired: Family
) -> None:
    """Two holders race with the same token: exactly one rotation succeeds, the other is a reuse.

    Each call gets its own unit of work, as two HTTP requests would. Neither may crash (500).
    """
    first = await _first_pair(db, tokens, clock, paired)

    async def attempt() -> TokenPair | InvalidRefresh:
        try:
            return await RefreshDeviceTokens(
                SqlUnitOfWork(db.sessions, clock), tokens, clock, reader=_reader(db, clock)
            )(first.refresh_token, IP)
        except InvalidRefresh as error:
            return error

    results = await asyncio.gather(attempt(), attempt())
    assert sorted(type(r).__name__ for r in results) == ["InvalidRefresh", "TokenPair"]
    assert await _device_status(db, paired.device_id) == "revoked"
    assert [event.action for event in await _audit(db)] == ["token_reuse_detected"]


def _uow_that_loses_the_race() -> MagicMock:
    """A unit of work whose read saw the row unused, but whose conditional UPDATE then lost (rowcount 0).

    With SQLite + BEGIN IMMEDIATE this cannot be produced with a real database (the second request
    waits before it reads), so the defence-in-depth branch is tested through the port instead.
    """
    uow = MagicMock()
    uow.__aenter__ = AsyncMock(return_value=uow)
    uow.__aexit__ = AsyncMock(return_value=None)
    uow.commit = AsyncMock()
    return uow


async def test_s7_losing_the_mark_used_race_is_treated_as_reuse(clock: FixedClock, tokens: DeviceTokenService) -> None:
    """Read 'unused', then another request used it first: a second copy exists → contain it (S7)."""
    uow = _uow_that_loses_the_race()
    unused = RefreshTokenRecord("a" * 64, uuid.uuid4(), uuid.uuid4(), clock.wall() + timedelta(days=1), False)
    uow.refresh_tokens.get = AsyncMock(return_value=unused)
    uow.refresh_tokens.mark_used = AsyncMock(return_value=False)
    uow.refresh_tokens.revoke_family = AsyncMock()
    uow.devices.revoke = AsyncMock(return_value=True)
    uow.audit.append = AsyncMock()
    with pytest.raises(InvalidRefresh):
        await RefreshDeviceTokens(uow, tokens, clock, reader=_reader_seeing(unused))("x" * 43, IP)
    uow.refresh_tokens.revoke_family.assert_awaited_once_with(unused.family_id)
    assert uow.audit.append.await_args.args[2] == "token_reuse_detected"
    uow.commit.assert_awaited_once()


# --- the write lock is only taken for a token that may be rotated (review PR #50 #4) ----------

NOT_BLOCKED_SEC = 2.0  # well under the 10 s SQLite busy timeout


async def test_f4_5_unknown_refresh_token_does_not_wait_for_the_write_lock(
    refresh: RefreshDeviceTokens, hold_write_lock: HoldWriteLock
) -> None:
    """A flood of made-up tokens must not queue behind (and delay) real enrolls and refreshes."""
    async with hold_write_lock():
        with pytest.raises(InvalidRefresh):
            await asyncio.wait_for(refresh("r" * 43, IP), NOT_BLOCKED_SEC)


async def test_f4_5_expired_refresh_token_does_not_wait_for_the_write_lock(
    db: Database,
    tokens: DeviceTokenService,
    clock: FixedClock,
    paired: Family,
    refresh: RefreshDeviceTokens,
    hold_write_lock: HoldWriteLock,
) -> None:
    first = await _first_pair(db, tokens, clock, paired)
    clock.advance(timedelta(days=30))
    async with hold_write_lock():
        with pytest.raises(InvalidRefresh):
            await asyncio.wait_for(refresh(first.refresh_token, IP), NOT_BLOCKED_SEC)


async def test_f4_5_a_valid_token_is_checked_again_inside_the_write_transaction(
    clock: FixedClock, tokens: DeviceTokenService
) -> None:
    """The read-only look said 'known', but the row is gone by the time we hold the lock: plain 401."""
    known = RefreshTokenRecord("a" * 64, uuid.uuid4(), uuid.uuid4(), clock.wall() + timedelta(days=1), False)
    uow = _uow_that_loses_the_race()
    uow.refresh_tokens.get = AsyncMock(return_value=None)
    with pytest.raises(InvalidRefresh):
        await RefreshDeviceTokens(uow, tokens, clock, reader=_reader_seeing(known))("x" * 43, IP)
    uow.commit.assert_not_awaited()


# --- retention: PRIVACY.md keeps refresh-token hashes 30 days (review PR #50) ------------------


async def test_f4_5_issuing_a_pair_deletes_expired_token_hashes(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, seed: Seed
) -> None:
    """No scheduler needed: every enroll/refresh deletes a bounded batch of expired hashes."""
    old_device, active = await seed(), await seed()
    await _first_pair(db, tokens, clock, old_device)  # that PC goes quiet and never refreshes again
    clock.advance(timedelta(days=30, seconds=1))
    await _first_pair(db, tokens, clock, active)
    assert [row.device_id for row in await _token_rows(db)] == [active.device_id]


async def test_f4_5_the_cleanup_batch_is_bounded(
    db: Database, tokens: DeviceTokenService, clock: FixedClock, seed: Seed
) -> None:
    """One request never deletes more than ``PURGE_BATCH`` rows inside the write lock."""
    family = await seed()
    for _ in range(PURGE_BATCH + 5):
        await _first_pair(db, tokens, clock, family)
    clock.advance(timedelta(days=30, seconds=1))
    await _first_pair(db, tokens, clock, family)
    assert len(await _token_rows(db)) == 5 + 1
