"""Child requests (NT3): the agent files them, the parent decides, a worker expires the rest.

``SubmitRequest`` is ``POST /requests``: the request of a child bound to the authenticated PC, stored once
per ``eid`` (a retried POST gets the stored state back, spec T-048 §2.1). A refusal is a ``RequestRefused``
with a stable code, rendered as a problem body so the agent treats it as final (T-100 §2.3).
Logs carry the kind and ids only, never the ``subject`` (NT2).

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import ChildRequestReply, ChildRequestUpload

from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.ports import (
    CommandPusher,
    DeviceRecord,
    FieldCipher,
    NewCommand,
    NewRequest,
    RequestPending,
    StoredRequest,
    UnitOfWork,
)
from ogk_server.application.request_commands import DecisionCommands, expire_request, expires_at, push_after_commit

log = structlog.get_logger(__name__)

MAX_PENDING_REPORTS = 20  # pending `wrong_block` per child (spec T-048 §2.1), the dashboard lists at most 20


class RequestRefused(Exception):
    """A request refused on purpose: ``status`` 404 / 409, ``code`` and ``extra`` (codes only) for the problem body."""

    def __init__(self, http_status: int, code: str, **extra: str) -> None:
        super().__init__(code)
        self.status = http_status
        self.code = code
        self.extra: dict[str, Any] = extra


@dataclass(frozen=True)
class SubmitResult:
    created: bool  # True: 201; False: a repeat of the same request, 200 with the stored state
    reply: ChildRequestReply


def reply_of(row: StoredRequest) -> ChildRequestReply:
    """The stored state as the agent reads it: minutes of an approved `more_time`, the code of a rejection."""
    if row.status == "approved":
        return ChildRequestReply(status="approved", minutes=row.minutes)
    if row.status == "rejected":
        return ChildRequestReply(status="rejected", reason_code=row.decision_code)
    return ChildRequestReply(status="pending")


def _same_request(device: DeviceRecord, new: NewRequest, row: StoredRequest) -> bool:
    sent = (device.id, new.child_id, new.kind, new.subject, new.minutes, new.reason)
    return sent == (row.device_id, row.child_id, row.kind, row.subject, row.minutes, row.reason)


class SubmitRequest:
    def __init__(
        self, uow: UnitOfWork, signer: CommandSigner, pusher: CommandPusher, cipher: FieldCipher, clock: Clock
    ) -> None:
        """``signer``, ``pusher`` and ``cipher``: a stale pending ``more_time`` is expired first, as the sweep would."""
        self._uow = uow
        self._signer = signer
        self._pusher = pusher
        self._commands = DecisionCommands(cipher)
        self._clock = clock

    async def __call__(self, device: DeviceRecord, body: ChildRequestUpload) -> SubmitResult:
        """Raises ``RequestRefused``: 404 ``child_not_bound``; 409 ``eid_conflict`` / ``request_pending`` /
        ``too_many_pending``."""
        now = self._clock.wall().replace(microsecond=0)  # whole seconds, like every decision time (review #142)
        new = NewRequest(
            eid=uuid.UUID(body.eid),
            child_id=uuid.UUID(body.child_id),
            kind=body.kind,
            subject=body.subject,
            minutes=body.minutes,
            reason=body.reason,
            created_at=now,
        )
        async with self._uow as uow:
            if new.child_id not in await uow.profiles.bound_children(device.id):  # in the write transaction
                raise RequestRefused(404, "child_not_bound")
            created, row, expired = await self._insert(uow, device, new, now)
            if not created:
                return self._repeat(device, new, row)
            if new.kind == "wrong_block" and await uow.requests.count_pending(new.child_id, new.kind) > (
                MAX_PENDING_REPORTS
            ):
                raise RequestRefused(409, "too_many_pending")  # leaving without commit drops the insert
            await uow.commit()
        if expired is not None:
            push_after_commit(self._pusher, self._signer, *expired)
        log.info("child_request_received", kind=new.kind, device_id=str(device.id))
        return SubmitResult(True, ChildRequestReply(status="pending"))

    async def _insert(
        self, uow: UnitOfWork, device: DeviceRecord, new: NewRequest, now: datetime
    ) -> tuple[bool, StoredRequest, tuple[uuid.UUID, NewCommand] | None]:
        """Store ``new``; a pending ``more_time`` past its 30 minutes (not swept yet) is expired first (review #142).

        Returns ``(created, row, expired)``: ``expired`` is the device and ``request_decided`` to push after
        the commit. Raises ``RequestRefused`` 409 ``request_pending`` while the pending one is still live.
        """
        try:
            created, row = await uow.requests.add(device, new)
            return created, row, None
        except RequestPending:
            stale = await uow.requests.pending_more_time(new.child_id)
            if stale is None or now < expires_at(stale):
                raise RequestRefused(409, "request_pending") from None
        done, command, served = await expire_request(uow, self._commands, stale, now)
        if not done:  # the parent decided it first: leaving without commit drops our "expired" command
            raise RequestRefused(409, "request_pending")
        try:
            created, row = await uow.requests.add(device, new)
        except RequestPending:  # someone else's request took the slot in between
            raise RequestRefused(409, "request_pending") from None
        expired = (served.id, command) if command is not None and served is not None else None
        return created, row, expired

    @staticmethod
    def _repeat(device: DeviceRecord, new: NewRequest, row: StoredRequest) -> SubmitResult:
        """Only the same device sending the same request learns the stored state (IDOR, spec T-048 §2.1)."""
        if not _same_request(device, new, row):
            log.warning("child_request_refused", code="eid_conflict", device_id=str(device.id))
            raise RequestRefused(409, "eid_conflict")
        return SubmitResult(False, reply_of(row))
