"""``ClearChildHistory``: the parent's "Delete all my child's data" (F3.4, spec T-046 §3.3).

One short write transaction marks the child "clearing" (``child.history_clearing_since``), deletes its
``daily_rollup`` and ``child_request`` rows, opens a ``history_purge`` row for every active PC the child
is bound to (each with a freshly minted signed ``purge``), and appends ``child.history_deleted`` (target
``child:<cid>``: the child sees in their parent-change log that their history was deleted, NT5). The
route pushes the returned commands over the WebSocket right after that commit (``on_committed``); the
heartbeat delivers them otherwise (``PurgeDelivery``).

The ``usage_event`` rows, which can number millions, then go in batches of ``RETENTION_BATCH``, one
short transaction each, so other families' writes are never stuck behind one long delete on SQLite
(net review I1). The last batch clears the mark. If the request dies midway, the retention job's first
step finishes the batches within the hour; while the mark is set, the child's uploads are refused and
no rollup is rebuilt, so nothing deleted can come back.

Until a PC acks its purge ``done``, uploads from that PC for that child are refused (``IngestEvents``),
so the PC's old outbox cannot recreate the deleted data. Both lock the PC's device row first
(``lock_active``, a no-op on SQLite, whose write transactions are serial): on PostgreSQL an upload
either commits before the delete (and is deleted) or reads the purge row after it (and is refused).
The profile, policies, bindings, commands, pairing codes and every audit row stay: clearing history
is not deleting the child (02 §5, T-084 D5).

Owner: SV-Server · Task: T-046, T-111
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import SignedEnvelope

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.ports import Actor, NotFound, UnitOfWork
from ogk_server.application.retention import PAUSE_SEC, RETENTION_BATCH
from ogk_server.application.row_delivery import SignedRowDelivery

log = structlog.get_logger(__name__)

PURGE = "purge"  # the wire kind (``ogk_core.protocol.messages.COMMAND_KINDS``)
HISTORY_DELETED = "child.history_deleted"


async def open_purge(
    uow: UnitOfWork, signer: CommandSigner, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime
) -> SignedEnvelope:
    """Open (or re-open) the purge of the pair and mint its first command, in ``uow``'s transaction."""
    await uow.purges.upsert(device_id, child_id, now)
    cmd_id = uuid.uuid4()
    await uow.purges.mint(device_id, child_id, None, cmd_id, now)
    return signer.sign_row(PURGE, device_id, child_id, cmd_id, now)


async def delete_marked_events(uow: UnitOfWork, child_id: uuid.UUID, batch: int) -> None:
    """Delete the events of a child marked "clearing", one short transaction per batch.

    Ends when a batch comes back short; the mark refuses new uploads meanwhile, so the loop ends.
    Shared by "Delete all my child's data" and the deletion of the child (T-111).
    """
    while True:
        async with uow as u:
            deleted = await u.history.delete_cleared_events(batch, Actor.system(), child_id)
            await u.commit()
        if deleted < batch:
            return
        await asyncio.sleep(PAUSE_SEC)


class PurgeDelivery(SignedRowDelivery):
    """The ``purge`` commands a PC should receive now, oldest request first (rules in ``row_delivery``).

    An unanswered purge is minted again at once instead of waiting an hour (net review I2).
    """

    def __init__(self, signer: CommandSigner) -> None:
        super().__init__(PURGE, signer, lambda uow: uow.purges, unanswered_waits=False)


@dataclass(frozen=True)
class ClearResult:
    envelopes: tuple[tuple[uuid.UUID, SignedEnvelope], ...]  # (device, first purge) to push after the commit
    devices: int


OnCommitted = Callable[[ClearResult], Awaitable[None]]


class ClearChildHistory:
    def __init__(self, uow: UnitOfWork, signer: CommandSigner, clock: Clock, batch: int = RETENTION_BATCH) -> None:
        self._uow = uow
        self._signer = signer
        self._clock = clock
        self._batch = batch

    async def __call__(
        self, actor: Actor, child_id: uuid.UUID, ip: str | None, on_committed: OnCommitted | None = None
    ) -> ClearResult:
        """``NotFound`` (404) for a child that is not the parent's; nothing is deleted then.

        ``on_committed`` runs right after the first transaction (the route pushes the purges), before the
        events are deleted in batches.
        """
        result = await self._start(actor, child_id, ip)
        if on_committed is not None:
            await on_committed(result)
        await self._delete_events(child_id)
        return result

    async def _start(self, actor: Actor, child_id: uuid.UUID, ip: str | None) -> ClearResult:
        async with self._uow as uow:
            await uow.children.get_owned(child_id, actor)
            await uow.children.lock(child_id, actor)  # a concurrent rollup write waits, then sees the audit row
            devices = await uow.profiles.devices_of(child_id, actor)
            for device_id in devices:  # before the delete: an upload holding the lock commits first (PostgreSQL)
                await uow.devices.lock_active(device_id)
            now = self._clock.wall()
            if not await uow.history.start_clear(child_id, now, actor):
                raise NotFound
            envelopes = [(d, await open_purge(uow, self._signer, d, child_id, now)) for d in devices]
            new = {"devices": len(envelopes)}
            await uow.audit.append(actor, ip, HISTORY_DELETED, f"child:{child_id}", new=new)
            await uow.commit()
        log.info("child_history_deleted", child_id=str(child_id), devices=len(envelopes))
        return ClearResult(tuple(envelopes), len(envelopes))

    async def _delete_events(self, child_id: uuid.UUID) -> None:
        try:
            await delete_marked_events(self._uow, child_id, self._batch)
        except Exception:  # not CancelledError: the retention job finishes it; the parent still gets 202
            log.error("child_history_clear_deferred", child_id=str(child_id))
