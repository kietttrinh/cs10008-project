"""Removing a child from a PC: the ``device_removal`` row and its signed ``deprovision`` (T-084 §3.10).

A PC erases a child's data only on a signed command, never on a ``401`` or an empty map (D10.2). The
server keeps the decision in ``device_removal`` and signs the command from that row each time it
delivers it. The delivery rules D2 (same bytes until ``not_after``, then one conditional re-mint), D3 (``REMOVAL_RETRY``
after a refusal, none after ``expired``, a new agent version ends the wait) and net review I1 live in
``row_delivery``, shared with the ``purge`` of T-046.

Owner: SV-Server · Task: T-094, T-046, T-112
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import DEPROVISION, SignedEnvelope

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.ports import Actor, UnitOfWork
from ogk_server.application.row_delivery import ROW_RETRY, SignedRowDelivery

log = structlog.get_logger(__name__)

REMOVAL_RETRY = ROW_RETRY  # wait after a refusal that an immediate retry would repeat (D3)
IDLE_TIMEOUT = timedelta(days=30)  # the refresh-token lifetime: an idle PC silent that long is revoked
IDLE_BATCH = 100  # idle PCs revoked in one round; a full round runs the next one at once


async def remove_binding(
    uow: UnitOfWork, signer: CommandSigner, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime
) -> SignedEnvelope:
    """Open the removal of an already deleted binding and mint its first command, in ``uow``'s transaction.

    Shared by every unbinding path (the parent's route, account deletion T-046). An open ``purge`` of the
    pair goes: the ``deprovision`` erases everything of the child on that PC (T-046). The child's queued
    commands end too, so binding the child again cannot revive an old "lock" (T-112).
    """
    await uow.commands.expire_pending(device_id, child_id)
    await uow.purges.delete(device_id, child_id)
    await uow.removals.upsert(device_id, child_id, now)
    cmd_id = uuid.uuid4()
    await uow.removals.mint(device_id, child_id, None, cmd_id, now)
    return signer.sign_removal(device_id, child_id, cmd_id, now)


DEPROVISIONED = "device.deprovisioned"  # the last removal is done on an idle PC
IDLE_EXPIRED = "device.idle_expired"  # an idle PC silent for IDLE_TIMEOUT


async def finished(uow: UnitOfWork, device_id: uuid.UUID) -> bool:
    """Idle (no binding) and every removal done: nothing is left for this PC to do."""
    return not await uow.profiles.bound_children(device_id) and await uow.removals.open_count(device_id) == 0


async def retire_device(uow: UnitOfWork, device_id: uuid.UUID, action: str, new: dict[str, Any] | None = None) -> bool:
    """Revoke an idle PC for the system, delete its refresh tokens, audit ``action``. False if not active.

    ``devices.revoke`` drops the join rows; the commit evicts the cache and closes the socket (4403).
    """
    if not await uow.devices.revoke(device_id, Actor.system()):
        return False
    await uow.refresh_tokens.delete_of_device(device_id)
    await uow.audit.append(Actor.system(), None, action, f"device:{device_id}", new=new)
    return True


class ExpireIdleDevices:
    """Revoke idle PCs silent for ``IDLE_TIMEOUT``, at most ``IDLE_BATCH`` a round (D4). Returns the count.

    An idle PC always has a removal row (it became idle by an unbinding; a cleaned one is revoked at
    once), so a PC that never sent a heartbeat counts from its latest removal. Silence counts, not
    refusals: an agent that heartbeats without knowing ``deprovision`` stays idle (spec §5).
    """

    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(self) -> int:
        revoked = 0
        cutoff = self._clock.wall() - IDLE_TIMEOUT
        async with self._uow as uow:
            for device_id in await uow.devices.idle_before(cutoff, IDLE_BATCH):
                # lock, then ask again: a heartbeat committed since the first read keeps the PC (review #140)
                if not await uow.devices.lock_active(device_id) or not await uow.devices.is_idle(device_id, cutoff):
                    continue
                revoked += await retire_device(uow, device_id, IDLE_EXPIRED, new={"idle_since_days": IDLE_TIMEOUT.days})
            await uow.commit()
        if revoked:
            log.info("idle_devices_expired", revoked=revoked)
        return revoked


class RemovalDelivery(SignedRowDelivery):
    """The ``deprovision`` commands a PC should receive now, oldest removal first (rules in ``row_delivery``)."""

    def __init__(self, signer: CommandSigner) -> None:
        super().__init__(DEPROVISION, signer, lambda uow: uow.removals)
