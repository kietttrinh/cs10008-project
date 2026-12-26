"""SubmitRequest on the real SQLite unit of work: bound child, idempotent by `eid`, one pending `more_time`.

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.protocol.messages import ChildRequestUpload
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.ports import DeviceRecord, EncryptedColumn
from ogk_server.application.request_commands import MORE_TIME_TTL
from ogk_server.application.requests import MAX_PENDING_REPORTS, RequestRefused, SubmitRequest
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import ChildRequest, Command, DeviceProfile
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.repositories import SqlRequestRepo
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from sqlalchemy import delete, func, select
from structlog.testing import capture_logs

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, Seed
    from ogk_core.protocol.messages import SignedEnvelope

NOW = datetime(2026, 12, 22, 10, 0, 0, 250000, tzinfo=UTC)
KEY = Ed25519PrivateKey.generate()


def _device(family: Family) -> DeviceRecord:
    return DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")


class _Cipher:
    def encrypt(self, column: EncryptedColumn, row_id: uuid.UUID, plaintext: str) -> str:
        return f"enc:{row_id}:{plaintext}"

    def decrypt(self, column: EncryptedColumn, row_id: uuid.UUID, stored: str) -> str:
        return stored.removeprefix(f"enc:{row_id}:")


class RecordingPusher:
    def __init__(self) -> None:
        self.sent: list[tuple[uuid.UUID, SignedEnvelope]] = []

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        self.sent.append((device_id, envelope))
        return True


def _submit(db: Database, now: datetime = NOW, pusher: RecordingPusher | None = None) -> SubmitRequest:
    clock = FixedClock(now)
    signer = CommandSigner(Ed25519PolicySigner(SigningKey("srv-test", KEY)), _Cipher())
    return SubmitRequest(SqlUnitOfWork(db.sessions, clock), signer, pusher or RecordingPusher(), _Cipher(), clock)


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


async def test_nt3_stale_pending_more_time_is_expired_first(db: Database, seed: Seed) -> None:
    """Review #142: a pending `more_time` past its 30 minutes, not yet swept, no longer blocks a new one.

    It is closed as the sweep would close it (rejected/expired plus a pushed ``request_decided``), then
    the new request is stored. One second earlier the old request still counts.
    """
    family = await seed()
    old = _more_time(family.child_id)
    await _submit(db)(_device(family), old)
    with pytest.raises(RequestRefused) as refused:
        await _submit(db, NOW + MORE_TIME_TTL - timedelta(seconds=1))(_device(family), _more_time(family.child_id))
    assert refused.value.code == "request_pending"
    pusher = RecordingPusher()
    result = await _submit(db, NOW + MORE_TIME_TTL, pusher)(_device(family), _more_time(family.child_id))
    assert result.created and result.reply.wire() == {"status": "pending"}
    rows = {str(r.eid): (r.status, r.decision_code) for r in await _rows(db)}
    assert rows[old.eid] == ("rejected", "expired") and len(rows) == 2
    [(device_id, envelope)] = pusher.sent
    assert device_id == family.device_id
    assert (envelope.body["kind"], envelope.body["args"]["request_id"]) == ("request_decided", old.eid)


async def test_nt3_stale_more_time_decided_meanwhile_rolls_back(
    db: Database, seed: Seed, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review #142 round 2: if the parent decides the stale request first, our expiry loses and rolls back.

    No orphan "expired" ``request_decided`` is kept or pushed for a request the parent decided, and the
    new request is not stored: 409 ``request_pending``, as ``DecideRequest`` and the sweep do.
    """
    family = await seed()
    await _submit(db)(_device(family), _more_time(family.child_id))
    real_decide = SqlRequestRepo.decide

    async def parent_wins(repo: SqlRequestRepo, eid: uuid.UUID, *_rest: object) -> bool:
        """The parent's approval commits just before our conditional UPDATE, which then matches no row."""
        await real_decide(repo, eid, "approved", "by_parent", None, NOW + MORE_TIME_TTL)
        return False

    monkeypatch.setattr(SqlRequestRepo, "decide", parent_wins)
    pusher = RecordingPusher()
    with pytest.raises(RequestRefused) as refused:
        await _submit(db, NOW + MORE_TIME_TTL, pusher)(_device(family), _more_time(family.child_id))
    assert (refused.value.status, refused.value.code) == (409, "request_pending")
    assert pusher.sent == []
    assert len(await _rows(db)) == 1  # the new request is not stored either
    async with db.read_sessions() as session:
        assert await session.scalar(select(func.count()).select_from(Command)) == 0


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
