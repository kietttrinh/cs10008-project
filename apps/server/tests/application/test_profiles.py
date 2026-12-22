"""``SqlProfileBindings``: the children a device serves come from ``device_profile`` (T-094).

Owner: SV-Server · Task: T-094 (replaces the T-012 shim tests)
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from ogk_server.application.ports import DeviceRecord, ProfileBindings
from ogk_server.infra.bindings import SqlProfileBindings
from ogk_server.infra.db import Database

if TYPE_CHECKING:
    from conftest import AddSibling, Seed


def _device(family_device: uuid.UUID, parent: uuid.UUID) -> DeviceRecord:
    return DeviceRecord(id=family_device, parent_id=parent, status="active")


async def test_f4_1_bindings_read_device_profile(db: Database, seed: Seed, add_sibling: AddSibling) -> None:
    family = await seed()
    bindings: ProfileBindings = SqlProfileBindings(db.read_sessions)
    device = _device(family.device_id, family.parent_id)
    assert await bindings.bound_children(device) == (family.child_id,)
    sibling = await add_sibling(family)
    assert await bindings.bound_children(device) == tuple(sorted((family.child_id, sibling)))


async def test_f4_1_unknown_or_revoked_device_has_no_children(db: Database, seed: Seed) -> None:
    revoked = await seed(device_status="revoked")
    bindings = SqlProfileBindings(db.read_sessions)
    assert await bindings.bound_children(_device(revoked.device_id, revoked.parent_id)) == ()
    assert await bindings.bound_children(_device(uuid.uuid4(), revoked.parent_id)) == ()
