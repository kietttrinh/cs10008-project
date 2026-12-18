"""SQL adapters of T-050: parents (failure counter, lock), sessions (compare-and-set), child creation.

Owner: SV-Server · Task: T-050
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, ChildRecord, NotFound, SessionRecord
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import PlainFieldCipher
from ogk_server.infra.models import Child, Parent, ParentSession
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select, update

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, Seed

LOCK = timedelta(minutes=15)


@pytest.fixture
def uow(db: Database, clock: FixedClock) -> SqlUnitOfWork:
    return SqlUnitOfWork(db.sessions, clock)


async def _parent_row(db: Database, parent_id: uuid.UUID) -> Parent:
    async with db.sessions() as session:
        return (await session.scalars(select(Parent).where(Parent.id == parent_id))).one()


async def _set(db: Database, parent_id: uuid.UUID, **values: object) -> None:
    async with db.sessions() as session, session.begin():
        await session.execute(update(Parent).where(Parent.id == parent_id).values(**values))


async def _fail(db: Database, clock: FixedClock, parent_id: uuid.UUID) -> object:
    async with SqlUnitOfWork(db.sessions, clock) as u:
        locked = await u.parents.record_failure(parent_id, clock.wall(), 5, LOCK)
        await u.commit()
    return locked


# --- ParentRepo ------------------------------------------------------------------------------


async def test_get_by_email_hash(db: Database, seed: Seed, uow: SqlUnitOfWork) -> None:
    family = await seed()
    row = await _parent_row(db, family.parent_id)
    async with uow:
        found = await uow.parents.get_by_email_hash(row.email_hash)
        missing = await uow.parents.get_by_email_hash("0" * 64)
    assert found is not None and missing is None
    assert (found.id, found.role, found.locale, found.failed_logins, found.locked_until) == (
        family.parent_id,
        "parent",
        "vi",
        0,
        None,
    )
    assert found.totp_enabled is False


async def test_totp_enabled_reflects_the_secret_column(db: Database, seed: Seed, uow: SqlUnitOfWork) -> None:
    family = await seed()
    await _set(db, family.parent_id, totp_secret_enc="set-by-t099")
    async with uow:
        assert (await uow.parents.get(Actor.parent(family.parent_id))).totp_enabled is True


async def test_get_returns_only_the_actors_own_account(seed: Seed, uow: SqlUnitOfWork) -> None:
    family = await seed()
    async with uow:
        assert (await uow.parents.get(Actor.parent(family.parent_id))).id == family.parent_id
        for actor in (Actor.parent(uuid.uuid4()), Actor.system(), Actor.child_view(family.child_id)):
            with pytest.raises(NotFound):
                await uow.parents.get(actor)


async def test_four_failures_do_not_lock(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    for _ in range(4):
        assert await _fail(db, clock, family.parent_id) is None
    row = await _parent_row(db, family.parent_id)
    assert (row.failed_logins, row.locked_until) == (4, None)


async def test_fifth_failure_locks_for_15_minutes_and_resets_the_count(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    family = await seed()
    for _ in range(4):
        await _fail(db, clock, family.parent_id)
    assert await _fail(db, clock, family.parent_id) == clock.wall() + LOCK
    row = await _parent_row(db, family.parent_id)
    assert (row.failed_logins, row.locked_until) == (0, clock.wall() + LOCK)


async def test_after_the_lock_expires_a_new_count_starts(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    for _ in range(5):
        await _fail(db, clock, family.parent_id)
    clock.advance(LOCK)
    assert await _fail(db, clock, family.parent_id) is None
    row = await _parent_row(db, family.parent_id)
    assert (row.failed_logins, row.locked_until) == (1, None)


async def test_f5_failures_during_the_lock_neither_count_nor_extend_it(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    """Guesses already past the lock check (a burst) still report the lock and cannot push it further."""
    family = await seed()
    for _ in range(5):
        await _fail(db, clock, family.parent_id)
    until = clock.wall() + LOCK
    clock.advance(timedelta(minutes=1))
    for _ in range(6):
        assert await _fail(db, clock, family.parent_id) == until
    row = await _parent_row(db, family.parent_id)
    assert (row.failed_logins, row.locked_until) == (0, until)


async def test_f5_parallel_failures_cannot_exceed_5(db: Database, clock: FixedClock, seed: Seed) -> None:
    """Five wrong passwords at the same moment: one atomic UPDATE each, so the fifth locks."""
    family = await seed()
    results = await asyncio.gather(*(_fail(db, clock, family.parent_id) for _ in range(5)))
    assert results.count(clock.wall() + LOCK) == 1
    row = await _parent_row(db, family.parent_id)
    assert (row.failed_logins, row.locked_until) == (0, clock.wall() + LOCK)


async def test_reset_failures_and_set_pw_hash(db: Database, clock: FixedClock, seed: Seed, uow: SqlUnitOfWork) -> None:
    family = await seed()
    for _ in range(3):
        await _fail(db, clock, family.parent_id)
    async with uow:
        await uow.parents.reset_failures(family.parent_id)
        await uow.parents.set_pw_hash(family.parent_id, "$argon2id$new")
        await uow.commit()
    row = await _parent_row(db, family.parent_id)
    assert (row.failed_logins, row.locked_until, row.pw_hash) == (0, None, "$argon2id$new")


async def test_unlock_is_for_the_system_actor_only_and_touches_nothing_else(
    db: Database, clock: FixedClock, seed: Seed, uow: SqlUnitOfWork
) -> None:
    family = await seed()
    await _set(db, family.parent_id, totp_secret_enc="t", pw_hash="$argon2id$keep")
    for _ in range(5):
        await _fail(db, clock, family.parent_id)
    async with uow:
        with pytest.raises(NotFound):
            await uow.parents.unlock(family.parent_id, Actor.parent(family.parent_id))
        assert await uow.parents.unlock(family.parent_id, Actor.system()) is True
        assert await uow.parents.unlock(uuid.uuid4(), Actor.system()) is False
        await uow.commit()
    row = await _parent_row(db, family.parent_id)
    assert (row.failed_logins, row.locked_until, row.totp_secret_enc, row.pw_hash) == (0, None, "t", "$argon2id$keep")


# --- SessionRepo -----------------------------------------------------------------------------


async def _add_session(
    db: Database, clock: FixedClock, family: Family, expected: str, id_hash: str = "a" * 64, ttl: int = 12
) -> bool:
    async with SqlUnitOfWork(db.sessions, clock) as u:
        added = await u.sessions.add_if_hash_matches(
            family.parent_id, expected, id_hash, clock.wall() + timedelta(hours=ttl), "csrf", now=clock.wall()
        )
        await u.commit()
    return added


async def test_session_is_added_when_the_verified_hash_is_still_current(
    db: Database, clock: FixedClock, seed: Seed, uow: SqlUnitOfWork
) -> None:
    family = await seed()
    assert await _add_session(db, clock, family, "x") is True  # the seed's pw_hash
    async with uow:
        found = await uow.sessions.get("a" * 64)
    assert found == SessionRecord("a" * 64, family.parent_id, clock.wall() + timedelta(hours=12), "csrf")


async def test_reset_blocks_inflight_login_session(db: Database, clock: FixedClock, seed: Seed) -> None:
    """Spec T-085 §3.14: the password changed after the verification → no session is inserted."""
    family = await seed()
    async with SqlUnitOfWork(db.sessions, clock) as u:
        await u.parents.set_pw_hash(family.parent_id, "$argon2id$after-reset")
        await u.commit()
    assert await _add_session(db, clock, family, "x") is False
    async with db.sessions() as session:
        assert (await session.scalars(select(ParentSession))).all() == []


async def test_session_for_an_unknown_parent_is_not_added(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    ghost = type(family)(uuid.uuid4(), family.child_id, family.device_id)
    assert await _add_session(db, clock, ghost, "x") is False


async def test_delete_one_all_and_expired_sessions(
    db: Database, clock: FixedClock, seed: Seed, uow: SqlUnitOfWork
) -> None:
    family, other = await seed(), await seed()
    await _add_session(db, clock, family, "x", "1" * 64)
    await _add_session(db, clock, family, "x", "2" * 64, ttl=1)
    await _add_session(db, clock, family, "x", "3" * 64)
    await _add_session(db, clock, other, "x", "4" * 64, ttl=1)
    clock.advance(timedelta(hours=1))  # sessions 2 and 4 expire exactly now
    async with uow:
        assert await uow.sessions.delete_expired_of(family.parent_id, clock.wall()) == 1
        await uow.sessions.delete("1" * 64)
        assert await uow.sessions.get("1" * 64) is None
        assert await uow.sessions.get("4" * 64) is not None  # another parent's: untouched
        assert await uow.sessions.delete_all_of(family.parent_id) == 1
        await uow.commit()
    async with db.sessions() as session:
        assert [s.id_hash for s in (await session.scalars(select(ParentSession))).all()] == ["4" * 64]


# --- ChildRepo.add / count_of ----------------------------------------------------------------


async def test_parent_adds_a_child_of_their_own(db: Database, seed: Seed, uow: SqlUnitOfWork) -> None:
    family = await seed()
    actor = Actor.parent(family.parent_id)
    async with uow:
        child = await uow.children.add(actor, "An", 2017, "6-11")
        assert await uow.children.count_of(actor) == 2
        await uow.commit()
    assert child.parent_id == family.parent_id and isinstance(child, ChildRecord)
    async with db.sessions() as session:
        row = (await session.scalars(select(Child).where(Child.id == child.id))).one()
    assert (row.display_name_enc, row.birth_year, row.age_preset) == ("An", 2017, "6-11")


async def test_count_of_is_per_parent(seed: Seed, uow: SqlUnitOfWork) -> None:
    family = await seed()
    async with uow:
        assert await uow.children.count_of(Actor.parent(family.parent_id)) == 1
        assert await uow.children.count_of(Actor.parent(uuid.uuid4())) == 0


async def test_only_a_parent_can_add_or_count_children(seed: Seed, uow: SqlUnitOfWork) -> None:
    family = await seed()
    async with uow:
        for actor in (Actor.system(), Actor.child_view(family.child_id)):
            with pytest.raises(NotFound):
                await uow.children.add(actor, "An", 2017, "6-11")
            with pytest.raises(NotFound):
                await uow.children.count_of(actor)


# --- FieldCipher / Unit of Work --------------------------------------------------------------


def test_plain_field_cipher_is_the_identity_until_t051() -> None:
    cipher = PlainFieldCipher()
    assert cipher.decrypt(cipher.encrypt("Mẹ")) == cipher.encrypt("Mẹ") == "Mẹ"


async def test_parent_and_session_repositories_are_gone_after_the_block(uow: SqlUnitOfWork) -> None:
    async with uow:
        assert uow.parents is not None and uow.sessions is not None
    with pytest.raises(AttributeError):
        _ = uow.parents
    with pytest.raises(AttributeError):
        _ = uow.sessions


async def test_f5_no_session_is_added_while_the_account_is_locked(db: Database, clock: FixedClock, seed: Seed) -> None:
    """The lock is checked again inside the insert: a right guess verified during a burst gets nothing."""
    family = await seed()
    await _set(db, family.parent_id, locked_until=clock.wall() + LOCK)
    assert await _add_session(db, clock, family, "x") is False
    clock.advance(LOCK)
    assert await _add_session(db, clock, family, "x") is True  # an expired lock does not block
