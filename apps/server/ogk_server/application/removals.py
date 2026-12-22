"""Removing a child from a PC: the ``device_removal`` row and its signed ``deprovision`` (T-084 §3.10).

A PC erases a child's data only on a signed command, never on a ``401`` or an empty map (D10.2). The
server keeps the decision in ``device_removal`` and signs the command from that row each time it
delivers it:

- **D2:** while the last command has not expired, every path (heartbeat, WebSocket replay) sends the
  same bytes, so the agent's used-id store sees a harmless replay; after ``not_after`` the next
  heartbeat mints a fresh ``cmd_id`` (a conditional update, so two concurrent heartbeats mint once).
- **D3:** after a ``rejected`` answer (``unknown_kind``, ``malformed``, …) the next try waits
  ``REMOVAL_RETRY``; an ``expired`` answer clears the command so the next heartbeat mints at once; a
  new agent version ends the wait (``RecordHeartbeat``).

Owner: SV-Server · Task: T-094
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from ogk_core.protocol.messages import SignedEnvelope

from ogk_server.application.command_envelope import COMMAND_LIFETIME, CommandSigner
from ogk_server.application.ports import RemovalRecord, UnitOfWork

REMOVAL_RETRY = timedelta(hours=1)  # wait after a refusal that an immediate retry would repeat (D3)
IDLE_TIMEOUT = timedelta(days=30)  # the refresh-token lifetime: an idle PC silent that long is revoked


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


class RemovalDelivery:
    """The ``deprovision`` commands a PC should receive now, oldest removal first."""

    def __init__(self, signer: CommandSigner) -> None:
        self._signer = signer

    async def for_heartbeat(self, uow: UnitOfWork, device_id: uuid.UUID, now: datetime) -> list[SignedEnvelope]:
        """Reuse an unexpired command, mint one when none is current, skip a removal that is waiting."""
        envelopes: list[SignedEnvelope] = []
        for row in await uow.removals.open_for_device(device_id):
            if _waiting(row, now):
                continue
            if _current(row, now):
                envelopes.append(self._sign(row))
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
        assert row.last_cmd_id is not None and row.last_issued_at is not None
        return self._signer.sign_removal(row.device_id, row.child_id, row.last_cmd_id, row.last_issued_at)


def _waiting(row: RemovalRecord, now: datetime) -> bool:
    return row.rejected_at is not None and now < row.rejected_at + REMOVAL_RETRY


def _current(row: RemovalRecord, now: datetime) -> bool:
    return row.last_issued_at is not None and now < row.last_issued_at + COMMAND_LIFETIME
