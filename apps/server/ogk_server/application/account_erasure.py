"""One step of erasing a closed account's personal data (F3.4, spec T-125 §3 A steps 2 and 3).

The account was marked by ``close_account`` (phase 1). Each step is the work of one short transaction: a
batch of one child's events, with the last batch the child itself (its policies, commands, codes and
bindings go by cascade), and, once no child is left, the parent's own columns. The state is in the
database only, so whoever runs the next step (the request, the operator CLI or the hourly job) goes on
where the last one stopped. What stays until every PC has cleaned up holds ids only: the ``parent`` row,
the ``device`` rows and their open ``device_removal`` rows.

Owner: SV-Server · Task: T-125
"""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime

from ogk_server.application.ports import Actor, UnitOfWork

DATA_ERASED = "account.data_erased"


async def erase_step(u: UnitOfWork, parent_id: uuid.UUID, now: datetime, batch: int) -> bool:
    """Do one step in ``u``'s transaction, which the caller commits. False when nothing is left to erase."""
    system = Actor.system()
    child_id = await u.children.first_of_marked(parent_id, system)
    if child_id is not None:
        await _erase_child(u, parent_id, child_id, now, batch)
        return True
    if await u.parents.erase_marked(parent_id, secrets.token_hex(32), system):
        await u.recovery_codes.replace_all(parent_id, [])
        await u.password_resets.delete_all_for_parent(parent_id)
        await u.sessions.delete_all_of(parent_id)
        await u.audit.append(system, None, DATA_ERASED, f"parent:{parent_id}")
    return False


async def _erase_child(u: UnitOfWork, parent_id: uuid.UUID, child_id: uuid.UUID, now: datetime, batch: int) -> None:
    system = Actor.system()
    await u.history.start_clear_of_marked(parent_id, now, system)  # also a child created while the account closed
    if await u.history.delete_cleared_events(batch, system, child_id) >= batch:
        return
    for device_id in await u.profiles.devices_of(child_id, system):  # paired while the account closed
        await u.profiles.unbind(device_id, child_id, system)
        await u.removals.upsert(device_id, child_id, now)  # its next heartbeat gets the signed ``deprovision``
    await u.children.delete_of_marked(child_id, system)
