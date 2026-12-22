"""SubmitRequest on the real SQLite unit of work: bound child, idempotent by `eid`, one pending `more_time`.

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest
from ogk_core.protocol.messages import ChildRequestUpload
from ogk_server.application.ports import DeviceRecord
from ogk_server.application.requests import MAX_PENDING_REPORTS, RequestRefused, SubmitRequest
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import ChildRequest, DeviceProfile
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import delete, func, select
from structlog.testing import capture_logs

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, Seed

NOW = datetime(2026, 12, 22, 10, 0, 0, 250000, tzinfo=UTC)


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")


def _submit(db: Database) -> SubmitRequest:
    clock = FixedClock(NOW)
    return SubmitRequest(SqlUnitOfWork(db.sessions, clock), clock)


def _more_time(child_id: uuid.UUID, **changes: Any) -> ChildRequestUpload:
    body: dict[str, Any] = {
        "eid": str(uuid.uuid4()),
        "child_id": str(child_id),
        "kind": "more_time",
        "minutes": 15,
        "reason": "homework",
    }
    return ChildRequestUpload.model_validate({**body, **changes})


def _report(child_id: uuid.UUID, subject: str = "games.example") -> ChildRequestUpload:
    return ChildRequestUpload.model_validate(
        {"eid": str(uuid.uuid4()), "child_id": str(child_id), "kind": "wrong_block", "subject": subject}
    )


async def _rows(db: Database) -> list[ChildRequest]:
    async with db.read_sessions() as session:
        return list((await session.execute(select(ChildRequest))).scalars())


async def test_nt3_post_request_creates_pending(db: Database, seed: Seed) -> None:
    family = await seed()
    body = _more_time(family.child_id)
    result = await _submit(db)(_device(family), body)
    assert result.created and result.reply.wire() == {"status": "pending"}
    [row] = await _rows(db)
    assert (str(row.eid), row.device_id, row.child_id, row.status, row.minutes, row.reason) == (
        body.eid,
        family.device_id,
        family.child_id,
        "pending",
        15,
        "homework",
    )
    assert row.created_at == NOW.replace(microsecond=0)  # whole seconds, like the decision time (review #142)


async def test_nt3_post_request_child_must_be_bound(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    with pytest.raises(RequestRefused) as refused:
        await _submit(db)(_device(family), _more_time(other.child_id))
    assert (refused.value.status, refused.value.code) == (404, "child_not_bound")
    assert await _rows(db) == []


async def test_nt3_post_request_for_an_unbound_child_is_404(db: Database, seed: Seed) -> None:
    """Review #142: the binding is read from ``device_profile`` in the write transaction (T-094)."""
    family = await seed()
    async with db.sessions() as session, session.begin():
        await session.execute(delete(DeviceProfile).where(DeviceProfile.device_id == family.device_id))
    with pytest.raises(RequestRefused) as refused:
        await _submit(db)(_device(family), _more_time(family.child_id))
    assert (refused.value.status, refused.value.code) == (404, "child_not_bound")
    assert await _rows(db) == []


async def test_nt3_repeat_post_returns_stored_state(db: Database, seed: Seed) -> None:
    family = await seed()
    body = _more_time(family.child_id)
    await _submit(db)(_device(family), body)
    again = await _submit(db)(_device(family), body)
    assert not again.created and again.reply.wire() == {"status": "pending"}
    async with db.sessions() as session, session.begin():
        row = (await session.execute(select(ChildRequest))).scalar_one()
        row.status, row.decision_code, row.decided_at = "approved", "by_parent", NOW
    assert (await _submit(db)(_device(family), body)).reply.wire() == {"status": "approved", "minutes": 15}
    async with db.sessions() as session, session.begin():
        row = (await session.execute(select(ChildRequest))).scalar_one()
        row.status, row.decision_code = "rejected", "expired"
    assert (await _submit(db)(_device(family), body)).reply.wire() == {"status": "rejected", "reason_code": "expired"}
    assert len(await _rows(db)) == 1


async def test_nt3_eid_of_other_device_is_409(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    body = _more_time(family.child_id)
    await _submit(db)(_device(family), body)
    stolen = _more_time(other.child_id, eid=body.eid)
    changed = _more_time(family.child_id, eid=body.eid, minutes=30)
    for device, attempt in ((_device(other), stolen), (_device(family), changed)):
        with pytest.raises(RequestRefused) as refused:
            await _submit(db)(device, attempt)
        assert (refused.value.status, refused.value.code) == (409, "eid_conflict")


async def test_nt3_one_pending_more_time_per_child(db: Database, seed: Seed) -> None:
    family = await seed()
    await _submit(db)(_device(family), _more_time(family.child_id))
    with pytest.raises(RequestRefused) as refused:
        await _submit(db)(_device(family), _more_time(family.child_id))
    assert (refused.value.status, refused.value.code) == (409, "request_pending")


async def test_nt3_pending_wrong_block_cap(db: Database, seed: Seed) -> None:
    family = await seed()
    for i in range(MAX_PENDING_REPORTS):
        await _submit(db)(_device(family), _report(family.child_id, f"s{i}.example"))
    with pytest.raises(RequestRefused) as refused:
        await _submit(db)(_device(family), _report(family.child_id, "one-more.example"))
    assert (refused.value.status, refused.value.code) == (409, "too_many_pending")
    async with db.read_sessions() as session:
        assert await session.scalar(select(func.count()).select_from(ChildRequest)) == MAX_PENDING_REPORTS
    assert MAX_PENDING_REPORTS == 20


async def test_nt3_submit_logs_no_subject(db: Database, seed: Seed) -> None:
    family = await seed()
    with capture_logs() as logs:
        await _submit(db)(_device(family), _report(family.child_id, "secret-site.example"))
    assert logs and "secret-site" not in repr(logs)
