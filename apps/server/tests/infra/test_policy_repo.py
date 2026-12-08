"""PolicyRepo: the latest signed policy of a child, scoped by actor (04 §5.5).

Owner: SV-Server · Task: T-012
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from ogk_server.application.ports import Actor, NotFound, PolicyRecord
from ogk_server.infra.db import Database
from ogk_server.infra.models import Policy
from ogk_server.infra.repositories import SqlPolicyRepo

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Seed

ISSUED = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)


async def _add_policy(db: Database, child_id: uuid.UUID, version: int, body: dict[str, Any] | None = None) -> None:
    async with db.sessions() as session, session.begin():
        session.add(
            Policy(
                child_id=child_id,
                version=version,
                body=body if body is not None else {"version": version},
                signature=bytes([version]) * 64,
                kid="srv-2026-12",
                issued_at=ISSUED,
                expires_at=ISSUED + timedelta(days=7),
                created_by=uuid.uuid4(),
            )
        )


async def _latest(db: Database, child_id: uuid.UUID, actor: Actor) -> tuple[int, PolicyRecord | None]:
    async with db.sessions() as session:
        repo = SqlPolicyRepo(session)
        return await repo.latest_version(child_id, actor), await repo.latest(child_id, actor)


async def test_f4_6_child_without_policy_has_version_0(db: Database, seed: Seed) -> None:
    """Heartbeat reports latest_policy_version 0, so a correct agent never asks GET /policy."""
    family = await seed()
    assert await _latest(db, family.child_id, Actor.child_view(family.child_id)) == (0, None)


async def test_f4_6_policy_returns_highest_version(db: Database, seed: Seed) -> None:
    family = await seed()
    for version in (1, 3, 2):  # insertion order must not matter
        await _add_policy(db, family.child_id, version)
    version, record = await _latest(db, family.child_id, Actor.child_view(family.child_id))
    assert version == 3
    assert record == PolicyRecord(version=3, body={"version": 3}, signature=bytes([3]) * 64, kid="srv-2026-12")


async def test_f4_6_policy_body_survives_the_json_column(db: Database, seed: Seed) -> None:
    """The stored signature covers JCS(body): the JSON round trip must give back the same values."""
    family = await seed()
    body = {"child_id": str(family.child_id), "tz": "Asia/Ho_Chi_Minh", "budgets": [{"minutes": None}], "n": 2**31 - 1}
    await _add_policy(db, family.child_id, 1, body)
    _, record = await _latest(db, family.child_id, Actor.child_view(family.child_id))
    assert record is not None and record.body == body


async def test_f4_6_policy_is_scoped_to_the_actor(db: Database, seed: Seed) -> None:
    """Another child's view or another parent sees no policy at all, exactly as if there were none."""
    family, other = await seed(), await seed()
    await _add_policy(db, family.child_id, 5)
    assert await _latest(db, family.child_id, Actor.child_view(other.child_id)) == (0, None)
    assert await _latest(db, family.child_id, Actor.parent(other.parent_id)) == (0, None)
    assert (await _latest(db, family.child_id, Actor.parent(family.parent_id)))[0] == 5
    assert (await _latest(db, family.child_id, Actor.admin(uuid.uuid4())))[0] == 5


async def test_f4_6_system_actor_reads_no_policy(db: Database, seed: Seed) -> None:
    """Only the roles of 04 §5.5 read a child's policy, like ChildRepo.get_owned."""
    family = await seed()
    await _add_policy(db, family.child_id, 1)
    with pytest.raises(NotFound):
        await _latest(db, family.child_id, Actor.system())
