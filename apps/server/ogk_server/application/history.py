"""``ClearChildHistory``: the parent's "Delete all my child's data" (F3.4, spec T-046 §3.3).

One write transaction deletes the child's ``usage_event``, ``daily_rollup`` and ``child_request`` rows,
opens a ``history_purge`` row for every active PC the child is bound to (each with a freshly minted
signed ``purge``), and appends ``child.history_deleted`` (target ``child:<cid>``: the child sees in their
parent-change log that their history was deleted, NT5). The route pushes the returned commands over
the WebSocket after the commit; the heartbeat delivers them otherwise (``PurgeDelivery``).

Until a PC acks its purge ``done``, uploads from that PC for that child are refused (``IngestEvents``),
so the PC's old outbox cannot recreate the deleted data. Both lock the PC's device row first
(``lock_active``, a no-op on SQLite, whose write transactions are serial): on PostgreSQL an upload
either commits before the delete (and is deleted) or reads the purge row after it (and is refused).
The profile, policies, bindings, commands, pairing codes and every audit row stay: clearing history
is not deleting the child (02 §5, T-084 D5).

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import SignedEnvelope

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.ports import Actor, NotFound, UnitOfWork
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


class ClearChildHistory:
    def __init__(self, uow: UnitOfWork, signer: CommandSigner, clock: Clock) -> None:
        self._uow = uow
        self._signer = signer
        self._clock = clock

    async def __call__(self, actor: Actor, child_id: uuid.UUID, ip: str | None) -> ClearResult:
        """``NotFound`` (404) for a child that is not the parent's; nothing is deleted then."""
        async with self._uow as uow:
            await uow.children.get_owned(child_id, actor)
            await uow.children.lock(child_id, actor)  # a concurrent rollup write waits, then sees the audit row
            devices = await uow.profiles.devices_of(child_id, actor)
            for device_id in devices:  # before the delete: an upload holding the lock commits first (PostgreSQL)
                await uow.devices.lock_active(device_id)
            if not await uow.history.clear(child_id, actor):
                raise NotFound
            now = self._clock.wall()
            envelopes = [(d, await open_purge(uow, self._signer, d, child_id, now)) for d in devices]
            new = {"devices": len(envelopes)}
            await uow.audit.append(actor, ip, HISTORY_DELETED, f"child:{child_id}", new=new)
            await uow.commit()
        log.info("child_history_deleted", child_id=str(child_id), devices=len(envelopes))
        return ClearResult(tuple(envelopes), len(envelopes))
