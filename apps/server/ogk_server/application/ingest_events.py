"""``POST /events:batch`` use case: store each usage event exactly once, answer by ``eid`` (F3.1, 02 §7.4).

At-least-once delivery from the agent + the ``eid`` primary key = exactly-once effect: a resent
batch comes back as ``duplicate`` and the agent deletes those rows from its outbox.

A row is **rejected** (stored nowhere, the agent drops it, spec T-040 Q1) when its ``child_id`` is
not bound to the authenticated device, or its ``ts`` has no UTC offset, lies more than
``FUTURE_SKEW`` after server time or is older than ``RETENTION``. ``device_id`` is always the
token's, never the body's (Q2). Logs carry counts only: never an ``eid``, ``ts``, ``subject`` or
``child_id`` (CLAUDE.md, ARCH §9).

Owner: SV-Server · Task: T-040
"""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timedelta

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.domain.events import UsageEvent
from ogk_core.protocol.messages import EventBatch, EventBatchReceipt

from ogk_server.application.ports import Actor, DeviceRecord, EventRow, ProfileBindings, UnitOfWork

FUTURE_SKEW = timedelta(minutes=10)
RETENTION = timedelta(days=90)  # PRIVACY.md §1: events older than this are never kept

CHILD_NOT_BOUND = "child_not_bound"
TS_OUT_OF_WINDOW = "ts_out_of_window"

log = structlog.get_logger(__name__)


class IngestEvents:
    def __init__(self, uow: UnitOfWork, clock: Clock, bindings: ProfileBindings) -> None:
        self._uow = uow
        self._clock = clock
        self._bindings = bindings

    async def __call__(self, device: DeviceRecord, batch: EventBatch) -> EventBatchReceipt:
        """``device`` comes from the verified token. Returns accepted / duplicate / rejected, in request order."""
        bound = set(await self._bindings.bound_children(device))
        now = self._clock.wall()
        rejected: dict[uuid.UUID, str] = {}  # eid → reason
        rows: dict[uuid.UUID, EventRow] = {}
        for event in batch.events:
            if event.eid in rows or event.eid in rejected:
                continue  # a second copy in the same batch: the receipt lists it as duplicate
            if (reason := _refusal(event.child_id, event.ts, bound, now)) is not None:
                rejected[event.eid] = reason
            else:
                rows[event.eid] = _row(event, device)
        inserted = await self._store(list(rows.values()))
        receipt = _receipt(batch, rows, rejected, inserted)
        _log(device, receipt, Counter(rejected.values()))
        return receipt

    async def _store(self, rows: list[EventRow]) -> set[uuid.UUID]:
        """One write transaction; per bound child (≤ 3, T-084) one insert scoped to that child's view."""
        by_child: dict[uuid.UUID, list[EventRow]] = {}
        for row in rows:
            by_child.setdefault(row.child_id, []).append(row)
        inserted: set[uuid.UUID] = set()
        if not by_child:
            return inserted
        async with self._uow as uow:
            for child_id, child_rows in by_child.items():
                inserted |= await uow.events.add_new(child_rows, Actor.child_view(child_id))
            await uow.commit()
        return inserted


def _refusal(child_id: uuid.UUID, ts: datetime, bound: set[uuid.UUID], now: datetime) -> str | None:
    if child_id not in bound:
        return CHILD_NOT_BOUND
    if ts.utcoffset() is None or ts > now + FUTURE_SKEW or ts < now - RETENTION:
        return TS_OUT_OF_WINDOW
    return None


def _row(event: object, device: DeviceRecord) -> EventRow:

    assert isinstance(event, UsageEvent)
    return EventRow(
        eid=event.eid,
        ts=event.ts,
        device_id=device.id,  # the token's, never the body's (Q2)
        child_id=event.child_id,
        type=event.type,
        subject=event.subject,
        duration_sec=event.duration_sec,
        policy_id=event.policy_id,
    )


def _receipt(
    batch: EventBatch, rows: dict[uuid.UUID, EventRow], rejected: dict[uuid.UUID, str], inserted: set[uuid.UUID]
) -> EventBatchReceipt:
    """Walk the request again: the first copy of an eid is accepted/duplicate/rejected, later copies duplicate."""
    accepted: list[uuid.UUID] = []
    duplicate: list[uuid.UUID] = []
    refused: list[uuid.UUID] = []
    seen: set[uuid.UUID] = set()
    for event in batch.events:
        eid = event.eid
        if eid in seen:
            duplicate.append(eid)
        elif eid in rejected:
            refused.append(eid)
        elif eid in inserted:
            accepted.append(eid)
        else:
            duplicate.append(eid)
        seen.add(eid)
    return EventBatchReceipt(accepted=accepted, duplicate=duplicate, rejected=refused)


def _log(device: DeviceRecord, receipt: EventBatchReceipt, reasons: Counter[str]) -> None:
    counts = {"accepted": len(receipt.accepted), "duplicate": len(receipt.duplicate), "rejected": len(receipt.rejected)}
    if receipt.rejected:
        log.info(
            "events_rejected",
            device_id=str(device.id),
            child_not_bound=reasons[CHILD_NOT_BOUND],
            ts_out_of_window=reasons[TS_OUT_OF_WINDOW],
            **counts,
        )
    else:
        log.debug("events_ingested", device_id=str(device.id), **counts)
