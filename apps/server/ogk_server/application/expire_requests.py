"""``ExpireRequests``: one round of the child-request worker (NT3, spec T-048 §2.3, D3).

* A pending ``more_time`` at least 30 minutes old, or a ``wrong_block`` at least 24 hours old, becomes
  ``rejected`` / ``expired``, with a system ``request_decided`` so the child's tray stops waiting.
* An approved ``more_time`` whose ``add_minutes`` expired unacknowledged (the PC was offline) gets one
  ``request_decided`` ``rejected`` / ``not_delivered``; the request itself stays ``approved``.

One transaction per round, at most ``batch`` rows of each kind; the commands are pushed after the commit.
Times come from the server clock. Logs carry counts only.

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

import structlog
from ogk_core.domain.clock import Clock

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.ports import (
    Actor,
    CommandPusher,
    FieldCipher,
    NewCommand,
    ProfileBindings,
    StoredRequest,
    UnitOfWork,
)
from ogk_server.application.request_commands import (
    MORE_TIME_TTL,
    NOTICE_GRACE,
    REPORT_TTL,
    DecisionCommands,
    expire_request,
    push_after_commit,
    serving_device,
)

log = structlog.get_logger(__name__)

BATCH = 500

Push = tuple[uuid.UUID, NewCommand]


@dataclass(frozen=True)
class ExpiryReport:
    expired: int
    notices: int
    more: bool  # a full batch: more rows are probably due, run again without waiting


class ExpireRequests:
    def __init__(
        self,
        uow: UnitOfWork,
        signer: CommandSigner,
        pusher: CommandPusher,
        bindings: ProfileBindings,
        cipher: FieldCipher,
        clock: Clock,
        batch: int = BATCH,
    ) -> None:
        self._uow = uow
        self._signer = signer
        self._pusher = pusher
        self._bindings = bindings
        self._commands = DecisionCommands(cipher)
        self._clock = clock
        self._batch = batch

    async def __call__(self) -> ExpiryReport:
        now = self._clock.wall().replace(microsecond=0)
        system = Actor.system()
        async with self._uow as uow:
            due = await uow.requests.due_for_expiry(system, now - MORE_TIME_TTL, now - REPORT_TTL, self._batch)
            late = await uow.requests.undelivered_approvals(system, now - NOTICE_GRACE, self._batch)
            expired = [p for row in due if (p := await self._expire(uow, row, now)) is not None]
            notices = [p for row in late if (p := await self._notice(uow, row, now)) is not None]
            await uow.commit()
        for device_id, command in (*expired, *notices):
            push_after_commit(self._pusher, self._signer, device_id, command)
        if due or late:
            log.info("child_requests_swept", expired=len(due), notices=len(notices))
        # Every due row is closed; a follow-up is skipped while its PC is gone and must not count as work left.
        return ExpiryReport(len(due), len(notices), more=self._batch in (len(due), len(notices)))

    async def _expire(self, uow: UnitOfWork, row: StoredRequest, now: datetime) -> Push | None:
        done, command, device = await expire_request(uow, self._commands, self._bindings, row, now)
        if not done:  # decided between the select and the update: roll back, or its command would be kept
            raise RuntimeError("expiry raced")  # the next round no longer selects it
        return (device.id, command) if command is not None and device is not None else None

    async def _notice(self, uow: UnitOfWork, row: StoredRequest, now: datetime) -> Push | None:
        """The one ``not_delivered`` follow-up; skipped (and found again next round) while the PC is gone."""
        device = await serving_device(uow, self._bindings, row, None)
        if device is None:
            return None
        command = self._commands.decided(None, row, "rejected", "not_delivered", now)
        await uow.commands.add(device, command)
        if not await uow.requests.mark_notice(row.eid, command.id):
            raise RuntimeError("notice raced")  # a second worker in one process is a wiring bug; the round rolls back
        return device.id, command
