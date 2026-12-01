"""Actor-scoped repositories: who may read which child (04 §5.5) and device authentication.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, ChildRecord, DeviceRecord, NotFound, RefreshTokenRecord
from ogk_server.infra.db import Database
from ogk_server.infra.repositories import SqlChildRepo, SqlDeviceRepo, SqlRefreshTokenRepo

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, Seed

# --- ChildRepo.get_owned ---------------------------------------------------------------------


async def _get_child(db: Database, child_id: uuid.UUID, actor: Actor) -> ChildRecord:
    async with db.sessions() as session:
        return await SqlChildRepo(session).get_owned(child_id, actor)


async def test_parent_gets_their_own_child(db: Database, seed: Seed) -> None:
    family = await seed()
    child = await _get_child(db, family.child_id, Actor.parent(family.parent_id))
    assert child == ChildRecord(id=family.child_id, parent_id=family.parent_id)


async def test_another_parent_gets_not_found(db: Database, seed: Seed) -> None:
    """404, not 403: another parent must not even learn that this child id exists."""
    family, other = await seed(), await seed()
    with pytest.raises(NotFound):
        await _get_child(db, family.child_id, Actor.parent(other.parent_id))


async def test_child_view_gets_only_its_own_child(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    assert (await _get_child(db, family.child_id, Actor.child_view(family.child_id))).id == family.child_id
    with pytest.raises(NotFound):
        await _get_child(db, other.child_id, Actor.child_view(family.child_id))


async def test_admin_gets_any_child(db: Database, seed: Seed) -> None:
    family = await seed()
    assert (await _get_child(db, family.child_id, Actor.admin(uuid.uuid4()))).id == family.child_id


async def test_system_actor_gets_no_child(db: Database, seed: Seed) -> None:
    """Only the roles listed in 04 §5.5 may read a child; anything else is refused."""
    family = await seed()
    with pytest.raises(NotFound):
        await _get_child(db, family.child_id, Actor.system())


async def test_unknown_child_is_not_found(db: Database) -> None:
    with pytest.raises(NotFound):
        await _get_child(db, uuid.uuid4(), Actor.admin(uuid.uuid4()))


# --- DeviceRepo.get_active -------------------------------------------------------------------


async def _get_device(db: Database, device_id: uuid.UUID) -> DeviceRecord | None:
    async with db.sessions() as session:
        return await SqlDeviceRepo(session).get_active(device_id)


async def test_active_device_is_found(db: Database, seed: Seed) -> None:
    family: Family = await seed()
    assert await _get_device(db, family.device_id) == DeviceRecord(
        id=family.device_id, child_id=family.child_id, status="active"
    )


async def test_revoked_or_unknown_device_is_none(db: Database, seed: Seed) -> None:
    revoked = await seed(device_status="revoked")
    assert await _get_device(db, revoked.device_id) is None
    assert await _get_device(db, uuid.uuid4()) is None


# --- DeviceRepo.revoke -----------------------------------------------------------------------


async def _revoke(db: Database, device_id: uuid.UUID, actor: Actor) -> bool:
    async with db.sessions() as session, session.begin():
        return await SqlDeviceRepo(session).revoke(device_id, actor)


async def test_system_revokes_an_active_device_once(db: Database, seed: Seed) -> None:
    """True only for the call that changed the state, so callers audit the event exactly once."""
    family = await seed()
    assert await _revoke(db, family.device_id, Actor.system()) is True
    assert await _get_device(db, family.device_id) is None
    assert await _revoke(db, family.device_id, Actor.system()) is False


async def test_parent_revokes_only_their_own_device(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    assert await _revoke(db, family.device_id, Actor.parent(other.parent_id)) is False
    assert await _get_device(db, family.device_id) is not None  # untouched
    assert await _revoke(db, family.device_id, Actor.parent(family.parent_id)) is True


async def test_child_view_cannot_revoke_a_device(db: Database, seed: Seed) -> None:
    family = await seed()
    with pytest.raises(NotFound):
        await _revoke(db, family.device_id, Actor.child_view(family.child_id))
    assert await _get_device(db, family.device_id) is not None


# --- RefreshTokenRepo ------------------------------------------------------------------------

EXPIRES = datetime(2026, 12, 29, 9, 15, 2, tzinfo=UTC)


async def _add_token(db: Database, device_id: uuid.UUID, family_id: uuid.UUID, token_hash: str) -> None:
    async with db.sessions() as session, session.begin():
        await SqlRefreshTokenRepo(session).add(token_hash, device_id, family_id, EXPIRES)


async def _token(db: Database, token_hash: str) -> RefreshTokenRecord | None:
    async with db.sessions() as session:
        return await SqlRefreshTokenRepo(session).get(token_hash)


async def test_refresh_token_is_found_by_its_hash(db: Database, seed: Seed) -> None:
    family, family_id = await seed(), uuid.uuid4()
    await _add_token(db, family.device_id, family_id, "a" * 64)
    assert await _token(db, "a" * 64) == RefreshTokenRecord(
        token_hash="a" * 64, device_id=family.device_id, family_id=family_id, expires_at=EXPIRES, used=False
    )
    assert await _token(db, "b" * 64) is None


async def test_mark_used_succeeds_exactly_once(db: Database, seed: Seed) -> None:
    """The conditional UPDATE is the single-use guarantee: only one caller ever gets True."""
    family = await seed()
    await _add_token(db, family.device_id, uuid.uuid4(), "a" * 64)
    async with db.sessions() as session, session.begin():
        repo = SqlRefreshTokenRepo(session)
        assert await repo.mark_used("a" * 64) is True
        assert await repo.mark_used("a" * 64) is False
        assert await repo.mark_used("b" * 64) is False  # unknown
    token = await _token(db, "a" * 64)
    assert token is not None and token.used


async def test_revoke_family_kills_every_token_of_that_family_only(db: Database, seed: Seed) -> None:
    family, stolen, other = await seed(), uuid.uuid4(), uuid.uuid4()
    await _add_token(db, family.device_id, stolen, "a" * 64)
    await _add_token(db, family.device_id, stolen, "b" * 64)
    await _add_token(db, family.device_id, other, "c" * 64)
    async with db.sessions() as session, session.begin():
        await SqlRefreshTokenRepo(session).revoke_family(stolen)
    used = {h: (await _token(db, h)).used for h in ("a" * 64, "b" * 64, "c" * 64)}  # type: ignore[union-attr]
    assert used == {"a" * 64: True, "b" * 64: True, "c" * 64: False}


async def test_refresh_token_expiry_is_kept_in_utc(db: Database, seed: Seed) -> None:
    family = await seed()
    await _add_token(db, family.device_id, uuid.uuid4(), "a" * 64)
    token = await _token(db, "a" * 64)
    assert token is not None and token.expires_at.utcoffset() == timedelta(0)
