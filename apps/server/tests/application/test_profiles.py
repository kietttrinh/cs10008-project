"""ProfileBindings shim: until T-094 a device serves exactly the child it was paired with.

Owner: SV-Server · Task: T-012 (spec T-084 §3.8)
"""

from __future__ import annotations

import uuid

from ogk_server.application.ports import DeviceRecord, ProfileBindings
from ogk_server.application.profiles import SingleChildBindings


async def test_f4_1_shim_returns_the_paired_child_only() -> None:
    child = uuid.uuid4()
    device = DeviceRecord(id=uuid.uuid4(), child_id=child, status="active")
    assert await SingleChildBindings().bound_children(device) == (child,)


async def test_f4_1_shim_is_a_profile_bindings() -> None:
    """The use cases depend on the port, so T-094 can swap in a repository query without touching them."""
    bindings: ProfileBindings = SingleChildBindings()
    device = DeviceRecord(id=uuid.uuid4(), child_id=uuid.uuid4(), status="active")
    assert len(await bindings.bound_children(device)) == 1
