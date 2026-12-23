"""Removing a child from a PC: the ``device_removal`` row and its signed ``deprovision`` (T-084 §3.10).

A PC erases a child's data only on a signed command, never on a ``401`` or an empty map (D10.2). The
server keeps the decision in ``device_removal`` and signs the command from that row each time it
delivers it:

- **D2:** while the last command has not expired, every path (heartbeat, WebSocket replay) sends the
  same bytes, so the agent's used-id store sees a harmless replay; after ``not_after`` the next
  heartbeat mints a fresh ``cmd_id`` (a conditional update, so two concurrent heartbeats mint once).
- **D3:** after a ``rejected`` answer (``unknown_kind``, ``malformed``, …) the next try waits
  ``REMOVAL_RETRY``; an ``expired`` answer clears the command so the next heartbeat mints at once; a
  new agent version ends the wait (``RecordHeartbeat``). A command that expires unanswered although a
  heartbeat delivered it counts as such a refusal (net review I1); one the PC never had is re-minted.

Owner: SV-Server · Task: T-094
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import SignedEnvelope

from ogk_server.application.command_envelope import COMMAND_LIFETIME, CommandSigner
from ogk_server.application.ports import Actor, RemovalRecord, UnitOfWork

log = structlog.get_logger(__name__)

REMOVAL_RETRY = timedelta(hours=1)  # wait after a refusal that an immediate retry would repeat (D3)
IDLE_TIMEOUT = timedelta(days=30)  # the refresh-token lifetime: an idle PC silent that long is revoked
UNANSWERED = "unanswered"  # server-side code: the PC had the command and never acked it (net review I1)
IDLE_BATCH = 100  # idle PCs revoked in one round; a full round runs the next one at once


async def remove_binding(
    uow: UnitOfWork, signer: CommandSigner, device_id: uuid.UUID, child_id: uuid.UUID, now: datetime
) -> SignedEnvelope:
    """Open the removal of an already deleted binding and mint its first command, in ``uow``'s transaction.

    Shared by every unbinding path (the parent's route now; child and account deletion later, T-046).
    """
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


class RemovalDelivery:
    """The ``deprovision`` commands a PC should receive now, oldest removal first."""

    def __init__(self, signer: CommandSigner) -> None:
        self._signer = signer

    async def for_heartbeat(
        self, uow: UnitOfWork, device_id: uuid.UUID, now: datetime, previous_seen: datetime | None = None
    ) -> list[SignedEnvelope]:
        """Reuse an unexpired command, mint one when none is current, skip a removal that is waiting.

        ``previous_seen``: when the PC's previous heartbeat came. If it fell inside the expired command's
        life, the PC had that command and never answered (a refusal it does not report, such as a bad
        signature): close it as refused, so the next try waits ``REMOVAL_RETRY`` (net review I1).
        """
        envelopes: list[SignedEnvelope] = []
        for row in await uow.removals.open_for_device(device_id):
            if _waiting(row, now):
                continue
            if _current(row, now):
                envelopes.append(self._sign(row))
                continue
            if row.last_cmd_id is not None and _delivered(row, previous_seen):
                await uow.removals.close(device_id, row.last_cmd_id, "rejected", UNANSWERED, now)
                continue
            cmd_id = uuid.uuid4()
            if await uow.removals.mint(device_id, row.child_id, row.last_cmd_id, cmd_id, now):
                envelopes.append(self._signer.sign_removal(device_id, row.child_id, cmd_id, now))
        return envelopes

    async def for_replay(self, reader: UnitOfWork, device_id: uuid.UUID, now: datetime) -> list[SignedEnvelope]:
        """On WebSocket connect: only unexpired commands; a read-only transaction never mints."""
        rows = await reader.removals.open_for_device(device_id)
        return [self._sign(row) for row in rows if not _waiting(row, now) and _current(row, now)]

    def _sign(self, row: RemovalRecord) -> SignedEnvelope:
        if row.last_cmd_id is None or row.last_issued_at is None:  # callers pass current rows only
            raise ValueError("removal has no command to sign")
        return self._signer.sign_removal(row.device_id, row.child_id, row.last_cmd_id, row.last_issued_at)


def _delivered(row: RemovalRecord, seen: datetime | None) -> bool:
    """A heartbeat at ``seen`` carried the row's command: it came while the command was current."""
    issued = row.last_issued_at
    return issued is not None and seen is not None and issued <= seen < issued + COMMAND_LIFETIME


def _waiting(row: RemovalRecord, now: datetime) -> bool:
    return row.rejected_at is not None and now < row.rejected_at + REMOVAL_RETRY


def _current(row: RemovalRecord, now: datetime) -> bool:
    return row.last_issued_at is not None and now < row.last_issued_at + COMMAND_LIFETIME
