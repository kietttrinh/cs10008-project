"""Actor-scoped repositories: who may read which child (04 §5.5) and device authentication.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, ChildRecord, DeviceRecord, NotFound
from ogk_server.infra.db import Database
from ogk_server.infra.repositories import SqlChildRepo, SqlDeviceRepo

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
