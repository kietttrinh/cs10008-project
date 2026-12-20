"""PolicyRepo: the latest signed policy of a child, scoped by actor (04 §5.5); ``add`` (T-020).

Owner: SV-Server · Task: T-012, T-020
"""

from __future__ import annotations

import dataclasses
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, ChildRecord, NewPolicy, NotFound, PolicyRecord, VersionTaken
from ogk_server.infra.db import Database
from ogk_server.infra.models import Policy
from ogk_server.infra.repositories import SqlPolicyRepo
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, Seed


async def _latest(db: Database, child_id: uuid.UUID, actor: Actor) -> tuple[int, PolicyRecord | None]:
    async with db.sessions() as session:
        repo = SqlPolicyRepo(session)
        return await repo.latest_version(child_id, actor), await repo.latest(child_id, actor)


async def test_f4_6_child_without_policy_has_version_0(db: Database, seed: Seed) -> None:
    """Heartbeat reports latest_policy_version 0, so a correct agent never asks GET /policy."""
    family = await seed()
    assert await _latest(db, family.child_id, Actor.child_view(family.child_id)) == (0, None)


async def test_f4_6_policy_returns_highest_version(db: Database, seed: Seed, add_policy: AddPolicy) -> None:
    family = await seed()
    for version in (1, 3, 2):  # insertion order must not matter
        await add_policy(family.child_id, version)
    version, record = await _latest(db, family.child_id, Actor.child_view(family.child_id))
    assert version == 3
    assert record == PolicyRecord(version=3, body={"version": 3}, signature=bytes([3]) * 64, kid="srv-2026-12")


async def test_f4_6_policy_body_survives_the_json_column(db: Database, seed: Seed, add_policy: AddPolicy) -> None:
    """The stored signature covers JCS(body): the JSON round trip must give back the same values."""
    family = await seed()
    body = {"child_id": str(family.child_id), "tz": "Asia/Ho_Chi_Minh", "budgets": [{"minutes": None}], "n": 2**31 - 1}
    await add_policy(family.child_id, 1, body)
    _, record = await _latest(db, family.child_id, Actor.child_view(family.child_id))
    assert record is not None and record.body == body


async def test_f4_6_policy_is_scoped_to_the_actor(db: Database, seed: Seed, add_policy: AddPolicy) -> None:
    """Another child's view or another parent sees no policy at all, exactly as if there were none."""
    family, other = await seed(), await seed()
    await add_policy(family.child_id, 5)
    assert await _latest(db, family.child_id, Actor.child_view(other.child_id)) == (0, None)
    assert await _latest(db, family.child_id, Actor.parent(other.parent_id)) == (0, None)
    assert (await _latest(db, family.child_id, Actor.parent(family.parent_id)))[0] == 5


async def test_f4_6_system_actor_reads_no_policy(db: Database, seed: Seed, add_policy: AddPolicy) -> None:
    """Only the roles of 04 §5.5 read a child's policy, like ChildRepo.get_owned."""
    family = await seed()
    await add_policy(family.child_id, 1)
    with pytest.raises(NotFound):
        await _latest(db, family.child_id, Actor.system())


ISSUED = datetime(2026, 12, 9, 8, 30, 15, tzinfo=UTC)


def _new_policy(version: int, created_by: uuid.UUID, body: dict[str, object] | None = None) -> NewPolicy:
    policy_id = uuid.uuid4()
    return NewPolicy(
        id=policy_id,
        version=version,
        body=body if body is not None else {"policy_id": str(policy_id), "version": version},
        signature=bytes([version]) * 64,
        kid="srv-2026-12",
        issued_at=ISSUED,
        expires_at=ISSUED + timedelta(days=7),
        created_by=created_by,
    )


async def _add(db: Database, child: ChildRecord, policy: NewPolicy, actor: Actor | None = None) -> None:
    async with db.sessions() as session:
        await SqlPolicyRepo(session).add(actor or Actor.parent(child.parent_id), child, policy)
        await session.commit()


async def test_f1_1_add_stores_a_row_that_latest_returns(db: Database, seed: Seed) -> None:
    family = await seed()
    child = ChildRecord(family.child_id, family.parent_id)
    policy = _new_policy(1, family.parent_id, {"tz": "Asia/Ho_Chi_Minh", "n": [1, None]})
    await _add(db, child, policy)
    version, record = await _latest(db, family.child_id, Actor.parent(family.parent_id))
    assert version == 1
    assert record == PolicyRecord(1, policy.body, policy.signature, "srv-2026-12")
    async with db.sessions() as session:
        row = (await session.execute(select(Policy))).scalar_one()
    assert (row.id, row.child_id, row.created_by) == (policy.id, family.child_id, family.parent_id)
    assert (row.issued_at, row.expires_at) == (ISSUED, ISSUED + timedelta(days=7))


async def test_f1_1_add_refuses_a_duplicate_version(db: Database, seed: Seed) -> None:
    """UNIQUE(child_id, version) is the last line of defence against two writers (spec §2)."""
    family = await seed()
    child = ChildRecord(family.child_id, family.parent_id)
    await _add(db, child, _new_policy(1, family.parent_id))
    with pytest.raises(VersionTaken):
        await _add(db, child, _new_policy(1, family.parent_id))
    assert (await _latest(db, family.child_id, Actor.parent(family.parent_id)))[0] == 1  # the first one stayed


async def test_f1_1_add_does_not_hide_other_integrity_errors(db: Database, seed: Seed) -> None:
    """Only a taken (child, version) is "version taken"; a bad row (here: a 63-byte signature) stays an error."""
    family = await seed()
    child = ChildRecord(family.child_id, family.parent_id)
    bad = dataclasses.replace(_new_policy(1, family.parent_id), signature=b"s" * 63)
    with pytest.raises(IntegrityError):
        await _add(db, child, bad)


async def test_f1_1_add_after_a_taken_version_leaves_the_session_usable(db: Database, seed: Seed) -> None:
    """On PostgreSQL a failed INSERT aborts the transaction unless it ran in a savepoint."""
    family = await seed()
    child = ChildRecord(family.child_id, family.parent_id)
    await _add(db, child, _new_policy(1, family.parent_id))
    async with db.sessions() as session:
        repo = SqlPolicyRepo(session)
        with pytest.raises(VersionTaken):
            await repo.add(Actor.parent(family.parent_id), child, _new_policy(1, family.parent_id))
        await repo.add(
            Actor.parent(family.parent_id), child, _new_policy(2, family.parent_id)
        )  # same transaction, still works
        await session.commit()
    assert (await _latest(db, family.child_id, Actor.parent(family.parent_id)))[0] == 2


async def test_f1_1_add_keeps_older_versions(db: Database, seed: Seed) -> None:
    """An edit is a new row; the old one is never updated (history, T-046 retention)."""
    family = await seed()
    child = ChildRecord(family.child_id, family.parent_id)
    await _add(db, child, _new_policy(1, family.parent_id))
    await _add(db, child, _new_policy(2, family.parent_id))
    async with db.sessions() as session:
        versions = sorted((await session.scalars(select(Policy.version))).all())
    assert versions == [1, 2]


async def test_f4_1_add_refuses_a_child_of_another_parent_and_a_non_writer(db: Database, seed: Seed) -> None:
    family, stranger = await seed(), await seed()
    child = ChildRecord(family.child_id, family.parent_id)
    policy = _new_policy(1, family.parent_id)
    for actor in (Actor.parent(stranger.parent_id), Actor.child_view(family.child_id)):
        with pytest.raises(NotFound):
            await _add(db, child, policy, actor)
    assert (await _latest(db, family.child_id, Actor.parent(family.parent_id)))[0] == 0  # nothing was stored


async def test_f4_7_add_accepts_the_system_actor_for_renewal(db: Database, seed: Seed) -> None:
    family = await seed()
    await _add(db, ChildRecord(family.child_id, family.parent_id), _new_policy(1, family.parent_id), Actor.system())
    assert (await _latest(db, family.child_id, Actor.parent(family.parent_id)))[0] == 1


async def test_f4_1_add_with_a_forged_child_record_is_not_found(db: Database, seed: Seed) -> None:
    """The owner comes from the database: a hand-built record naming the stranger as owner does not pass."""
    family, stranger = await seed(), await seed()
    forged = ChildRecord(family.child_id, stranger.parent_id)
    with pytest.raises(NotFound):
        await _add(db, forged, _new_policy(1, stranger.parent_id), Actor.parent(stranger.parent_id))
    assert (await _latest(db, family.child_id, Actor.parent(family.parent_id)))[0] == 0
