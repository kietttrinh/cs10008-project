"""ListChildren → ChildSummaryVM: own children only, by name (spec T-104 §3.5).

Owner: SV-Server · Task: T-104
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, NotFound
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import ChildRequest
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.web.children import ListChildren

if TYPE_CHECKING:
    from conftest import AddSibling, Seed


@pytest.fixture
def children(db: Database, clock: FixedClock, field_cipher: AesGcmFieldCipher) -> ListChildren:
    return ListChildren(SqlUnitOfWork(db.read_sessions, clock, read_only=True), field_cipher)


async def test_f3_2_list_children_own_only_and_by_name(
    seed: Seed, add_sibling: AddSibling, children: ListChildren
) -> None:
    mine, _other = await seed(), await seed()
    sibling = await add_sibling(mine)
    listed = await children(Actor.parent(mine.parent_id))
    assert [(c.id, c.name) for c in listed] == [(str(mine.child_id), "enc"), (str(sibling), "sib")]
    assert listed[0].age_preset == "6-11"


async def test_f3_2_list_children_empty_for_unknown_parent(children: ListChildren) -> None:
    assert await children(Actor.parent(uuid.uuid4())) == []


async def test_f5_list_children_refuses_other_roles(seed: Seed, children: ListChildren) -> None:
    family = await seed()
    for actor in (Actor.system(), Actor.child_view(family.child_id)):
        with pytest.raises(NotFound):
            await children(actor)


async def test_nt3_list_children_counts_only_pending_requests_of_each_own_child(
    db: Database, seed: Seed, add_sibling: AddSibling, children: ListChildren
) -> None:
    """T-127: the badge of the child picker; an answered request and another family's do not count."""
    mine, other = await seed(), await seed()
    sibling = await add_sibling(mine)
    rows = [
        (mine, sibling, "more_time", "pending"),
        (mine, sibling, "wrong_block", "pending"),
        (mine, mine.child_id, "more_time", "rejected"),
        (other, other.child_id, "more_time", "pending"),
    ]
    async with db.sessions() as session, session.begin():
        for family, child_id, kind, status in rows:
            session.add(
                ChildRequest(
                    eid=uuid.uuid4(), child_id=child_id, device_id=family.device_id, kind=kind, status=status,
                    subject="game.example" if kind == "wrong_block" else None,
                    minutes=15 if kind == "more_time" else None,
                    decided_at=None if status == "pending" else datetime(2026, 11, 29, 9, 1, tzinfo=UTC),
                    decision_code=None if status == "pending" else "by_parent",
                    created_at=datetime(2026, 11, 29, 9, 0, tzinfo=UTC),
                )
            )  # fmt: skip
    listed = await children(Actor.parent(mine.parent_id))
    assert {c.id: c.pending_request_count for c in listed} == {str(mine.child_id): 0, str(sibling): 2}
