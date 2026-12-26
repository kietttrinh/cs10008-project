"""ListChildren → ChildSummaryVM: own children only, by name (spec T-104 §3.5).

Owner: SV-Server · Task: T-104
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import Actor, NotFound
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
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
