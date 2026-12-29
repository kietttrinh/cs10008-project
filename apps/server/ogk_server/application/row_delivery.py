"""Delivery of a command that the server re-signs from a row each time: ``deprovision`` and ``purge``.

The decision lives in a table row (``device_removal`` for T-094, ``history_purge`` for T-046), never in
``command``. The command is rebuilt from the row's ``last_cmd_id`` and ``last_issued_at`` each time it
is delivered (T-094 decisions D2, D3 and net review I1, shared by both kinds):

- **D2:** while the last command has not expired, every path (heartbeat, WebSocket replay) sends the
  same bytes, so the agent's used-id store sees a harmless replay; after ``not_after`` the next
  heartbeat mints a fresh ``cmd_id`` (a conditional update, so two concurrent heartbeats mint once).
- **D3:** after a ``rejected`` answer the next try waits ``ROW_RETRY``; an ``expired`` answer clears the
  command so the next heartbeat mints at once; a new agent version ends the wait (``RecordHeartbeat``).
- **I1:** a command that expires unanswered although a heartbeat delivered it counts as a refusal; one
  the PC never had is re-minted. ``purge`` opts out (``unanswered_waits=False``, T-046 net review I2):
  its row also gates the child's uploads, so a lost ``done`` must not hold the gate for an hour; it
  is re-minted at once. The price: an agent that drops it without answering gets one on every heartbeat
  (about 0.56 MB a day with the WebSocket up, 3.3 MB with it down; 03 §4.5).

Owner: SV-Server · Task: T-094, T-046
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from typing import Protocol

from ogk_core.protocol.messages import SignedEnvelope

from ogk_server.application.command_envelope import COMMAND_LIFETIME, CommandSigner
from ogk_server.application.ports import UnitOfWork

ROW_RETRY = timedelta(hours=1)  # wait after a refusal that an immediate retry would repeat (D3)
UNANSWERED = "unanswered"  # server-side code: the PC had the command and never acked it (net review I1)


class SignedRow(Protocol):
    """What delivery reads of a row: ``RemovalRecord`` and ``PurgeRecord`` both have these fields."""

    @property
    def device_id(self) -> uuid.UUID: ...

    @property
    def child_id(self) -> uuid.UUID: ...

    @property
    def last_cmd_id(self) -> uuid.UUID | None: ...

    @property
    def last_issued_at(self) -> datetime | None: ...

    @property
    def rejected_at(self) -> datetime | None: ...


class SignedRowRepo(Protocol):
    """The three repository methods delivery needs (``RemovalRepo``, ``PurgeRepo``)."""

    async def open_for_device(self, device_id: uuid.UUID) -> Sequence[SignedRow]: ...  # pragma: no cover

    async def mint(
        self,
        device_id: uuid.UUID,
        child_id: uuid.UUID,
        old_cmd_id: uuid.UUID | None,
        new_cmd_id: uuid.UUID,
        now: datetime,
    ) -> bool: ...  # pragma: no cover

    async def close(
        self, device_id: uuid.UUID, cmd_id: uuid.UUID, result: str, code: str, now: datetime
    ) -> SignedRow | None: ...  # pragma: no cover


class SignedRowDelivery:
    """The commands of one ``kind`` a PC should receive now, in the repository's order."""

    def __init__(
        self,
        kind: str,
        signer: CommandSigner,
        repo: Callable[[UnitOfWork], SignedRowRepo],
        unanswered_waits: bool = True,
    ) -> None:
        self._kind = kind
        self._signer = signer
        self._repo = repo
        self._unanswered_waits = unanswered_waits

    async def for_heartbeat(
        self, uow: UnitOfWork, device_id: uuid.UUID, now: datetime, previous_seen: datetime | None = None
    ) -> list[SignedEnvelope]:
        """Reuse an unexpired command, mint one when none is current, skip a row that is waiting.

        ``previous_seen``: when the PC's previous heartbeat came. If it fell inside the expired command's
        life, the PC had that command and never answered (a refusal it does not report, such as a bad
        signature): close it as refused, so the next try waits ``ROW_RETRY`` (net review I1).
        """
        repo = self._repo(uow)
        envelopes: list[SignedEnvelope] = []
        for row in await repo.open_for_device(device_id):
            if waiting(row, now):
                continue
            if current(row, now):
                envelopes.append(self._sign(row))
                continue
            if self._unanswered_waits and row.last_cmd_id is not None and delivered(row, previous_seen):
                await repo.close(device_id, row.last_cmd_id, "rejected", UNANSWERED, now)
                continue
            cmd_id = uuid.uuid4()
            if await repo.mint(device_id, row.child_id, row.last_cmd_id, cmd_id, now):
                envelopes.append(self._signer.sign_row(self._kind, device_id, row.child_id, cmd_id, now))
        return envelopes

    async def for_replay(self, reader: UnitOfWork, device_id: uuid.UUID, now: datetime) -> list[SignedEnvelope]:
        """On WebSocket connect: only unexpired commands; a read-only transaction never mints."""
        rows = await self._repo(reader).open_for_device(device_id)
        return [self._sign(row) for row in rows if not waiting(row, now) and current(row, now)]

    def _sign(self, row: SignedRow) -> SignedEnvelope:
        if row.last_cmd_id is None or row.last_issued_at is None:  # callers pass current rows only
            raise ValueError("row has no command to sign")
        return self._signer.sign_row(self._kind, row.device_id, row.child_id, row.last_cmd_id, row.last_issued_at)


def delivered(row: SignedRow, seen: datetime | None) -> bool:
    """A heartbeat at ``seen`` carried the row's command: it came while the command was current."""
    issued = row.last_issued_at
    return issued is not None and seen is not None and issued <= seen < issued + COMMAND_LIFETIME


def waiting(row: SignedRow, now: datetime) -> bool:
    return row.rejected_at is not None and now < row.rejected_at + ROW_RETRY


def current(row: SignedRow, now: datetime) -> bool:
    return row.last_issued_at is not None and now < row.last_issued_at + COMMAND_LIFETIME
