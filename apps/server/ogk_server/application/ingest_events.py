"""``POST /events:batch`` use case: store each usage event exactly once, answer by ``eid`` (F3.1, 02 §7.4).

At-least-once delivery from the agent + the ``eid`` primary key = exactly-once effect: a resent
batch comes back as ``duplicate`` and the agent deletes those rows from its outbox.

A row is **rejected** (stored nowhere, the agent drops it, spec T-040 Q1) when its ``child_id`` is
not bound to the authenticated device, or its ``ts`` has no UTC offset, lies more than
``FUTURE_SKEW`` after server time or is older than ``RETENTION``, or while a ``purge`` of that child on
this device is open (T-046, "Delete all my child's data": the PC's old outbox must not recreate the
deleted rows). The binding and the purge are checked again inside the write transaction that inserts, so a
removal, a deleted child (T-111) or a purge committed after the first binding read still blocks them.
``device_id`` is always the token's, never the body's (Q2). Logs carry counts only: never an ``eid``,
``ts``, ``subject`` or ``child_id`` (CLAUDE.md, ARCH §9).

Daily quota (security review M1): a batch first reserves its rows against ``EventQuota`` (atomic,
so concurrent batches cannot overshoot). If they do not fit, the rows whose ``eid`` is already
stored are not counted: a pure resend still gets its 200 receipt (all ``duplicate``) even at the
cap, which keeps a lost 200 from becoming a 429. Only when genuinely new rows do not fit is the
batch refused with ``EventQuotaExceeded`` (429 until the next UTC midnight) before anything is
written; the first refusal of the day is audited (``device.event_quota_exceeded``, device id
only) and logged at WARNING. Rows given back (duplicates, a failed write) are released.

Owner: SV-Server · Task: T-040, T-046, T-111
"""

from __future__ import annotations

import math
import uuid
from collections import Counter
from datetime import UTC, date, datetime, timedelta

import structlog
from ogk_core.domain.clock import Clock
from ogk_core.domain.events import UsageEvent
from ogk_core.protocol.messages import EventBatch, EventBatchReceipt

from ogk_server.application.ports import (
    Actor,
    DeviceRecord,
    EventQuota,
    EventRow,
    ProfileBindings,
    UnitOfWork,
)

FUTURE_SKEW = timedelta(minutes=10)
RETENTION = timedelta(days=90)  # PRIVACY.md §1: events older than this are never kept

CHILD_NOT_BOUND = "child_not_bound"
TS_OUT_OF_WINDOW = "ts_out_of_window"
PURGE_PENDING = "purge_pending"  # server-side reason only: the receipt's ``rejected`` already means "drop it"
EVENT_QUOTA_AUDIT = "device.event_quota_exceeded"

log = structlog.get_logger(__name__)


class EventQuotaExceeded(Exception):
    """The device's events for today are used up: 429 with ``Retry-After`` = seconds to next UTC midnight."""

    code = "event_quota_exceeded"

    def __init__(self, retry_after: int) -> None:
        super().__init__(self.code)
        self.retry_after = retry_after


class IngestEvents:
    def __init__(
        self,
        uow: UnitOfWork,
        clock: Clock,
        bindings: ProfileBindings,
        quota: EventQuota,
        reader: UnitOfWork | None = None,
    ) -> None:
        """``reader``: a read-only unit of work for the lookups that must not take the write lock."""
        self._uow = uow
        self._reader = reader if reader is not None else uow
        self._clock = clock
        self._bindings = bindings
        self._quota = quota

    async def __call__(self, device: DeviceRecord, batch: EventBatch) -> EventBatchReceipt:
        """``device`` comes from the verified token. Returns accepted / duplicate / rejected, in request order."""
        now = self._clock.wall()
        day = now.astimezone(UTC).date()
        bound = set(await self._bindings.bound_children(device))
        rejected: dict[uuid.UUID, str] = {}  # eid → reason
        rows: dict[uuid.UUID, EventRow] = {}
        for event in batch.events:
            if event.eid in rows or event.eid in rejected:
                continue  # a second copy in the same batch: the receipt lists it as duplicate
            if (reason := _refusal(event.child_id, event.ts, bound, now)) is not None:
                rejected[event.eid] = reason
            else:
                rows[event.eid] = _row(event, device)
        reserved = await self._reserve(device, day, now, list(rows.values()))
        try:
            inserted, refused = await self._store(device, list(rows.values()))
        except BaseException:
            self._quota.release(device.id, day, reserved)
            raise
        self._quota.release(device.id, day, max(0, reserved - len(inserted)))
        rejected.update(refused)
        receipt = _receipt(batch, rows, rejected, inserted)
        _log(device, receipt, Counter(rejected.values()))
        return receipt

    async def _reserve(self, device: DeviceRecord, day: date, now: datetime, rows: list[EventRow]) -> int:
        """Reserve quota for the rows that are new; refuse (429) only if those do not fit."""
        if self._quota.reserve(device.id, day, len(rows)):
            return len(rows)
        async with self._reader as uow:
            known = await uow.events.existing([r.eid for r in rows])
        fresh = len(rows) - len(known)
        if fresh <= 0 or self._quota.reserve(device.id, day, fresh):
            return max(fresh, 0)
        await self._refuse(device, now)
        raise AssertionError("unreachable: _refuse always raises")  # pragma: no cover

    async def _store(self, device: DeviceRecord, rows: list[EventRow]) -> tuple[set[uuid.UUID], dict[uuid.UUID, str]]:
        """One write transaction; per bound child (≤ 3, T-084) one insert scoped to that child's view.

        Returns ``(inserted, refused)``: ``refused`` maps an eid to its reason. The child left the PC since the
        first read, its purge on this device is open, or the server is still deleting its events after a clear.
        """
        by_child: dict[uuid.UUID, list[EventRow]] = {}
        for row in rows:
            by_child.setdefault(row.child_id, []).append(row)
        inserted: set[uuid.UUID] = set()
        refused: dict[uuid.UUID, str] = {}
        if not by_child:
            return inserted, refused
        async with self._uow as uow:
            await uow.devices.lock_active(device.id)  # PostgreSQL: serialised with ClearChildHistory (T-046)
            bound = set(await uow.profiles.bound_children(device.id))  # an unbinding may have committed (T-111)
            purging = await uow.purges.open_children(device.id)
            purging |= await uow.history.clearing_among(set(by_child), Actor.system())  # events still going (I1)
            for child_id, child_rows in by_child.items():
                reason = CHILD_NOT_BOUND if child_id not in bound else PURGE_PENDING if child_id in purging else None
                if reason is not None:
                    refused.update((r.eid, reason) for r in child_rows)
                    continue
                inserted |= await uow.events.add_new(child_rows, Actor.child_view(child_id))
            await uow.commit()
        return inserted, refused

    async def _refuse(self, device: DeviceRecord, now: datetime) -> None:
        """Audit and log the first refusal of the server day, then raise ``EventQuotaExceeded``."""
        midnight = datetime.combine(now.astimezone(UTC).date(), datetime.min.time(), UTC)
        target = f"device:{device.id}"
        async with self._reader as uow:  # read first: a repeated 429 never takes the write lock
            audited = await uow.audit.exists_since(EVENT_QUOTA_AUDIT, target, midnight)
        if not audited:
            async with self._uow as uow:
                if not await uow.audit.exists_since(EVENT_QUOTA_AUDIT, target, midnight):  # re-check under the lock
                    await uow.audit.append(Actor.system(), None, EVENT_QUOTA_AUDIT, target)
                    await uow.commit()
                    log.warning("event_quota_exceeded", device_id=str(device.id))
        retry_after = math.ceil((midnight + timedelta(days=1) - now).total_seconds())
        raise EventQuotaExceeded(retry_after=max(1, retry_after))


def _refusal(child_id: uuid.UUID, ts: datetime, bound: set[uuid.UUID], now: datetime) -> str | None:
    if child_id not in bound:
        return CHILD_NOT_BOUND
    if ts.utcoffset() is None or ts > now + FUTURE_SKEW or ts < now - RETENTION:
        return TS_OUT_OF_WINDOW
    return None


def _row(event: UsageEvent, device: DeviceRecord) -> EventRow:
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
    """Explicit keys only: logging_setup's allowlist test scans every keyword of every log call."""
    accepted, duplicate, rejected = len(receipt.accepted), len(receipt.duplicate), len(receipt.rejected)
    if rejected:
        log.info(
            "events_rejected",
            device_id=str(device.id),
            accepted=accepted,
            duplicate=duplicate,
            rejected=rejected,
            child_not_bound=reasons[CHILD_NOT_BOUND],
            ts_out_of_window=reasons[TS_OUT_OF_WINDOW],
            purge_pending=reasons[PURGE_PENDING],
        )
    else:
        log.debug("events_ingested", device_id=str(device.id), accepted=accepted, duplicate=duplicate, rejected=0)
