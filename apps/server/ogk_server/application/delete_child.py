"""``DeleteChild``: the parent deletes a child's profile for good (F4.1, F3.4, spec T-111).

Three steps, so one large delete never holds SQLite's write lock (as in T-046):

1. One transaction removes the child from every PC (``unbind_child``: a ``device_removal`` row, a signed
   ``deprovision`` and an audit row each), deletes its unused pairing codes, marks its history "clearing"
   and appends ``child.history_deleted``, so a deletion that stops midway is on record.
2. The ``usage_event`` rows go in batches.
3. One transaction detaches a PC paired since step 1, appends ``child.deleted`` and deletes the ``child``
   row; its foreign keys take the policies, commands and everything else with it.

``device_removal`` has no foreign key to the child, so a PC that is offline now still gets its
``deprovision`` after the child is gone (T-094), unless it is idle and silent for 30 days (revoked).
If the request dies midway the child stays listed without PCs, and the same request finishes the job
(D2): a failure is never answered as a success. The audit rows stay for their year (D3) and hold no name.

Owner: SV-Server · Task: T-111
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import SignedEnvelope

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.history import HISTORY_DELETED, delete_marked_events
from ogk_server.application.ports import Actor, NotFound, UnitOfWork
from ogk_server.application.profiles import unbind_child
from ogk_server.application.retention import RETENTION_BATCH

log = structlog.get_logger(__name__)

CHILD_DELETED = "child.deleted"

Detached = list[tuple[uuid.UUID, SignedEnvelope]]  # (device, its first deprovision)
OnDetached = Callable[[Detached], None]


def _ignore(_detached: Detached) -> None:
    return None


class DeleteChild:
    def __init__(self, uow: UnitOfWork, signer: CommandSigner, clock: Clock, batch: int = RETENTION_BATCH) -> None:
        self._uow = uow
        self._signer = signer
        self._clock = clock
        self._batch = batch

    async def __call__(
        self, actor: Actor, child_id: uuid.UUID, ip: str | None, on_detached: OnDetached = _ignore
    ) -> int:
        """How many PCs the child was removed from; ``NotFound`` (404) for a child that is not the parent's.

        ``on_detached`` runs after each commit that removed the child from PCs (the route pushes the commands).
        """
        first = await self._detach(actor, child_id, ip)
        on_detached(first)
        await delete_marked_events(self._uow, child_id, self._batch)
        late = await self._erase(actor, child_id, ip, {device_id for device_id, _ in first})
        on_detached(late)
        devices = len({device_id for device_id, _ in (*first, *late)})
        log.info("child_deleted", child_id=str(child_id), devices=devices)
        return devices

    async def _detach(self, actor: Actor, child_id: uuid.UUID, ip: str | None) -> Detached:
        async with self._uow as uow:
            detached = await self._leave_pcs(uow, actor, child_id, ip)
            await uow.enroll_codes.delete_unused_of_child(child_id, actor)
            if not await uow.history.start_clear(child_id, self._clock.wall(), actor):
                raise NotFound
            # 0 PCs: no ``purge`` is sent, each PC gets a ``deprovision`` instead
            await uow.audit.append(actor, ip, HISTORY_DELETED, f"child:{child_id}", new={"devices": 0})
            await uow.commit()
        return detached

    async def _erase(self, actor: Actor, child_id: uuid.UUID, ip: str | None, before: set[uuid.UUID]) -> Detached:
        async with self._uow as uow:
            detached = await self._leave_pcs(uow, actor, child_id, ip)
            new = {"devices": len(before | {device_id for device_id, _ in detached})}
            await uow.audit.append(actor, ip, CHILD_DELETED, f"child:{child_id}", new=new)
            if not await uow.children.delete(child_id, actor):
                raise NotFound
            await uow.commit()
        return detached

    async def _leave_pcs(self, uow: UnitOfWork, actor: Actor, child_id: uuid.UUID, ip: str | None) -> Detached:
        """Check the owner, then unbind every PC. Lock order as ``ClearChildHistory``: the child, then its PCs."""
        await uow.children.get_owned(child_id, actor)
        if not await uow.children.lock(child_id, actor):
            raise NotFound
        devices = await uow.profiles.devices_of(child_id, actor)
        for device_id in devices:
            await uow.devices.lock_active(device_id)
        now = self._clock.wall()
        return [(d, (await unbind_child(uow, self._signer, actor, d, child_id, ip, now)).envelope) for d in devices]
