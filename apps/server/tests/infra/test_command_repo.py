"""SqlCommandRepo and SqlDeviceRepo.get_owned: ownership in the query, delivery filters, first ack wins.

Owner: SV-Server · Task: T-044, T-094
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, DeviceRecord, NewCommand, NotFound
from ogk_server.infra.db import Database
from ogk_server.infra.models import DeviceProfile
from ogk_server.infra.repositories import SqlCommandRepo, SqlDeviceRepo
from sqlalchemy import delete

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddSibling, Family, Seed

NOW = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")


def _new(family: Family, *, age: int = 0, life: int = 300, kind: str = "lock", **kw: object) -> NewCommand:
    created = NOW - timedelta(seconds=age)
    base = {
        "id": uuid.uuid4(),
        "child_id": family.child_id,
        "kind": kind,
        "args": {},
        "created_by": family.parent_id,
        "actor_display_enc": "enc:Mẹ",
        "created_at": created,
        "not_after": created + timedelta(seconds=life),
    }
    return NewCommand(**{**base, **kw})  # type: ignore[arg-type]


async def _add(db: Database, family: Family, command: NewCommand) -> None:
    async with db.sessions() as session, session.begin():
        await SqlCommandRepo(session).add(_device(family), command)


# ---- DeviceRepo.get_owned ---------------------------------------------------------------------
async def test_f4_2_device_get_owned(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    async with db.sessions() as session:
        repo = SqlDeviceRepo(session)
        assert await repo.get_owned(family.device_id, Actor.parent(family.parent_id)) == _device(family)
        with pytest.raises(NotFound):
            await repo.get_owned(family.device_id, Actor.parent(other.parent_id))
        for actor in (Actor.system(), Actor.child_view(family.child_id)):
            with pytest.raises(NotFound):
                await repo.get_owned(family.device_id, actor)
        with pytest.raises(NotFound):
            await repo.get_owned(uuid.uuid4(), Actor.parent(family.parent_id))


async def test_f4_2_device_get_owned_hides_a_revoked_device(db: Database, seed: Seed) -> None:
    family = await seed(device_status="revoked")
    async with db.sessions() as session:
        with pytest.raises(NotFound):
            await SqlDeviceRepo(session).get_owned(family.device_id, Actor.parent(family.parent_id))


# ---- add / pending_for_device -----------------------------------------------------------------
async def test_f4_2_command_repo_round_trip(db: Database, seed: Seed) -> None:
    family = await seed()
    command = _new(family, kind="add_minutes", args={"minutes": 15})
    await _add(db, family, command)
    async with db.sessions() as session:
        [record] = await SqlCommandRepo(session).pending_for_device(family.device_id, NOW, 20)
    assert (record.id, record.kind, record.args, record.child_id) == (
        command.id,
        "add_minutes",
        {"minutes": 15},
        family.child_id,
    )
    assert (record.created_by, record.actor_display_enc) == (family.parent_id, "enc:Mẹ")
    assert (record.created_at, record.not_after) == (command.created_at, command.not_after)
    assert (record.status, record.result, record.code, record.acked_at) == ("pending", None, None, None)


async def test_f4_2_command_repo_pending_filters(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    fresh_old, fresh_new = _new(family, age=60), _new(family, age=10)
    expired = _new(family, age=600)  # not_after = NOW - 300 s
    acked = _new(family)
    await _add(db, family, fresh_new)
    await _add(db, family, fresh_old)
    await _add(db, family, expired)
    await _add(db, family, acked)
    async with db.sessions() as session, session.begin():
        await SqlCommandRepo(session).ack(acked.id, family.device_id, "done", "", NOW)
    async with db.sessions() as session, session.begin():  # another device's command, same table
        await SqlCommandRepo(session).add(
            DeviceRecord(other.device_id, other.parent_id, "active"), _new(other, kind="unlock")
        )
    async with db.sessions() as session:
        repo = SqlCommandRepo(session)
        listed = await repo.pending_for_device(family.device_id, NOW, 20)
        assert [c.id for c in listed[:2]] == [fresh_old.id, fresh_new.id]  # oldest first
        assert {c.id for c in listed} == {fresh_old.id, fresh_new.id}
        assert len(await repo.pending_for_device(family.device_id, NOW, 1)) == 1
        # `not_after` itself is already too late: the agent refuses a command at that second.
        assert await repo.pending_for_device(family.device_id, fresh_new.not_after, 20) == []


# ---- ack --------------------------------------------------------------------------------------
async def test_f4_1_pending_skips_commands_of_an_unbound_child(
    db: Database, seed: Seed, add_sibling: AddSibling
) -> None:
    """Review #140 item 1: a lock queued for a child before the unbinding is never delivered after it."""
    family = await seed()
    sibling = await add_sibling(family)
    gone, kept = _new(family), _new(family, child_id=sibling)
    await _add(db, family, gone)
    await _add(db, family, kept)
    async with db.sessions() as session, session.begin():
        await session.execute(
            delete(DeviceProfile).where(
                DeviceProfile.device_id == family.device_id, DeviceProfile.child_id == family.child_id
            )
        )
    async with db.sessions() as session:
        pending = await SqlCommandRepo(session).pending_for_device(family.device_id, NOW, 20)
    assert [record.id for record in pending] == [kept.id]


async def test_f4_2_command_repo_ack_first_wins(db: Database, seed: Seed) -> None:
    family = await seed()
    command = _new(family)
    await _add(db, family, command)
    async with db.sessions() as session, session.begin():
        repo = SqlCommandRepo(session)
        assert await repo.ack(command.id, family.device_id, "rejected", "gate_closed", NOW) is True
        assert await repo.ack(command.id, family.device_id, "done", "", NOW + timedelta(seconds=5)) is False
    async with db.sessions() as session:
        record = await SqlCommandRepo(session).get_owned(command.id, _device(family))
    assert (record.status, record.result, record.code, record.acked_at) == ("acked", "rejected", "gate_closed", NOW)


async def test_f4_2_command_repo_ack_other_device_untouched(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    command = _new(family)
    await _add(db, family, command)
    async with db.sessions() as session, session.begin():
        repo = SqlCommandRepo(session)
        assert await repo.ack(command.id, other.device_id, "done", "", NOW) is False
        assert await repo.ack(uuid.uuid4(), family.device_id, "done", "", NOW) is False
    async with db.sessions() as session:
        record = await SqlCommandRepo(session).get_owned(command.id, _device(family))
    assert (record.status, record.result) == ("pending", None)


async def test_f4_2_command_repo_ack_after_expiry_is_recorded(db: Database, seed: Seed) -> None:
    family = await seed()
    command = _new(family, age=900)  # long past its not_after, still stored as "pending"
    await _add(db, family, command)
    async with db.sessions() as session, session.begin():
        assert await SqlCommandRepo(session).ack(command.id, family.device_id, "done", "", NOW) is True
    async with db.sessions() as session:
        record = await SqlCommandRepo(session).get_owned(command.id, _device(family))
    assert (record.status, record.result) == ("acked", "done")


# ---- get_owned --------------------------------------------------------------------------------
async def test_f4_2_command_repo_get_owned_is_bound_to_the_device(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    command = _new(family)
    await _add(db, family, command)
    async with db.sessions() as session:
        with pytest.raises(NotFound):
            await SqlCommandRepo(session).get_owned(command.id, _device(other))
        with pytest.raises(NotFound):
            await SqlCommandRepo(session).get_owned(uuid.uuid4(), _device(family))
