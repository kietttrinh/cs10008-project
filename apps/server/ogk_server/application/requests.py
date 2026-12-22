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

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.protocol.messages import ChildRequestReply, ChildRequestUpload

from ogk_server.application.ports import (
    DeviceRecord,
    NewRequest,
    RequestPending,
    StoredRequest,
    UnitOfWork,
)

log = structlog.get_logger(__name__)

MAX_PENDING_REPORTS = 20  # pending `wrong_block` per child (spec T-048 §2.1), the dashboard lists at most 20


class RequestRefused(Exception):
    """A request refused on purpose: ``status`` 404 / 409, ``code`` and ``extra`` (codes only) for the problem body."""

    def __init__(self, http_status: int, code: str, **extra: str) -> None:
        super().__init__(code)
        self.status = http_status
        self.code = code
        self.extra = extra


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
    def __init__(self, uow: UnitOfWork, clock: Clock) -> None:
        self._uow = uow
        self._clock = clock

    async def __call__(self, device: DeviceRecord, body: ChildRequestUpload) -> SubmitResult:
        """Raises ``RequestRefused``: 404 ``child_not_bound``; 409 ``eid_conflict`` / ``request_pending`` /
        ``too_many_pending``."""
        new = NewRequest(
            eid=uuid.UUID(body.eid),
            child_id=uuid.UUID(body.child_id),
            kind=body.kind,
            subject=body.subject,
            minutes=body.minutes,
            reason=body.reason,
            # whole seconds, like every decision time (signed), so ``decided_at >= created_at`` holds even when
            # the parent answers within the same second (review #142)
            created_at=self._clock.wall().replace(microsecond=0),
        )
        async with self._uow as uow:
            if new.child_id not in await uow.profiles.bound_children(device.id):  # in the write transaction
                raise RequestRefused(404, "child_not_bound")
            try:
                created, row = await uow.requests.add(device, new)
            except RequestPending:
                raise RequestRefused(409, "request_pending") from None
            if not created:
                return self._repeat(device, new, row)
            if new.kind == "wrong_block" and await uow.requests.count_pending(new.child_id, new.kind) > (
                MAX_PENDING_REPORTS
            ):
                raise RequestRefused(409, "too_many_pending")  # leaving without commit drops the insert
            await uow.commit()
        log.info("child_request_received", kind=new.kind, device_id=str(device.id))
        return SubmitResult(True, ChildRequestReply(status="pending"))

    @staticmethod
    def _repeat(device: DeviceRecord, new: NewRequest, row: StoredRequest) -> SubmitResult:
        """Only the same device sending the same request learns the stored state (IDOR, spec T-048 §2.1)."""
        if not _same_request(device, new, row):
            log.warning("child_request_refused", code="eid_conflict", device_id=str(device.id))
            raise RequestRefused(409, "eid_conflict")
        return SubmitResult(False, reply_of(row))
