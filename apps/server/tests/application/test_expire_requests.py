"""ExpireRequests and RequestExpiryWorker: unanswered requests end, an undelivered approval is told once.

Owner: SV-Server · Task: T-048, T-112
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.expire_requests import ExpireRequests, ExpiryReport
from ogk_server.application.ports import EncryptedColumn
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, ChildRequest, Command, DeviceProfile
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.repositories import SqlRequestRepo
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from ogk_server.workers.request_expiry import RequestExpiryWorker
from sqlalchemy import delete, func, select
from structlog.testing import capture_logs

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, Seed
    from ogk_core.protocol.messages import SignedEnvelope

KEY = Ed25519PrivateKey.generate()
NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)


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


def _expire(
    db: Database,
    pusher: RecordingPusher,
    *,
    now: datetime = NOW,
    batch: int = 500,
) -> ExpireRequests:
    clock = FixedClock(now)
    signer = CommandSigner(Ed25519PolicySigner(SigningKey("srv-test", KEY)), _Cipher())
    return ExpireRequests(SqlUnitOfWork(db.sessions, clock), signer, pusher, _Cipher(), clock, batch)


async def _request(db: Database, family: Family, kind: str, age: timedelta, **fields: object) -> uuid.UUID:
    eid = uuid.uuid4()
    body: dict[str, object] = {"minutes": 15, "reason": "other"} if kind == "more_time" else {"subject": "a.example"}
    async with db.sessions() as session, session.begin():
        session.add(
            ChildRequest(
                eid=eid,
                child_id=family.child_id,
                device_id=family.device_id,
                kind=kind,
                created_at=NOW - age,
                **{**body, **fields},
            )
        )
    return eid


async def _row(db: Database, eid: uuid.UUID) -> ChildRequest:
    async with db.read_sessions() as session:
        return await session.get_one(ChildRequest, eid)


async def _commands(db: Database) -> list[Command]:
    async with db.read_sessions() as session:
        return list((await session.execute(select(Command))).scalars())


async def test_nt3_worker_expires_old_requests(db: Database, seed: Seed) -> None:
    family = await seed()
    old_time = await _request(db, family, "more_time", timedelta(minutes=30))
    young_report = await _request(db, family, "wrong_block", timedelta(hours=23))
    old_report = await _request(db, family, "wrong_block", timedelta(hours=24, seconds=1), subject="b.example")
    pusher = RecordingPusher()
    report = await _expire(db, pusher)()
    assert report == ExpiryReport(expired=2, notices=0, more=False)
    for eid in (old_time, old_report):
        row = await _row(db, eid)
        assert (row.status, row.decision_code, row.decided_at) == ("rejected", "expired", NOW)
        assert row.cmd_id is not None
    assert (await _row(db, young_report)).status == "pending"
    commands = await _commands(db)
    assert {(c.kind, c.created_by, c.args["reason_code"]) for c in commands} == {("request_decided", None, "expired")}
    assert len(pusher.sent) == 2
    async with db.read_sessions() as session:
        assert await session.scalar(select(func.count()).select_from(AuditLog)) == 0  # nobody decided


async def test_nt3_expiry_uses_server_clock(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family, "more_time", timedelta(minutes=29, seconds=59))
    assert (await _expire(db, RecordingPusher())()).expired == 0
    assert (await _expire(db, RecordingPusher(), now=NOW + timedelta(seconds=1))()).expired == 1
    assert (await _row(db, eid)).status == "rejected"


async def test_nt3_expiry_batch_reports_more(db: Database, seed: Seed) -> None:
    family = await seed()
    for i in range(3):
        await _request(db, family, "wrong_block", timedelta(days=2), subject=f"s{i}.example")
    assert (await _expire(db, RecordingPusher(), batch=2)()) == ExpiryReport(expired=2, notices=0, more=True)
    assert (await _expire(db, RecordingPusher(), batch=2)()) == ExpiryReport(expired=1, notices=0, more=False)


async def test_nt3_expiry_that_loses_the_race_stores_no_command(
    db: Database, seed: Seed, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The parent decided between the select and the update: no orphan ``expired`` command is kept or sent."""
    family = await seed()
    eid = await _request(db, family, "more_time", timedelta(hours=1))

    async def lost(*_: object) -> bool:
        return False

    monkeypatch.setattr(SqlRequestRepo, "decide", lost)
    pusher = RecordingPusher()
    with pytest.raises(RuntimeError, match="expiry raced"):
        await _expire(db, pusher)()
    assert (await _commands(db), pusher.sent, (await _row(db, eid)).status) == ([], [], "pending")


async def _undelivered_approval(db: Database, family: Family) -> uuid.UUID:
    """An approved ``more_time`` whose ``add_minutes`` passed ``not_after`` five minutes ago, never acked."""
    eid = await _request(db, family, "more_time", timedelta(minutes=20))
    grant = uuid.uuid4()
    async with db.sessions() as session, session.begin():
        session.add(
            Command(
                id=grant,
                device_id=family.device_id,
                child_id=family.child_id,
                kind="add_minutes",
                args={"minutes": 15, "request_id": str(eid)},
                created_at=NOW - timedelta(minutes=10),
                not_after=NOW - timedelta(minutes=5),
            )
        )
        await session.flush()
        row = await session.get_one(ChildRequest, eid)
        row.status, row.decision_code, row.decided_at, row.cmd_id = (
            "approved",
            "by_parent",
            NOW - timedelta(minutes=10),
            grant,
        )
    return eid


async def test_nt3_undelivered_approval_sends_not_delivered_once(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _undelivered_approval(db, family)
    pusher = RecordingPusher()
    assert (await _expire(db, pusher)()).notices == 1
    assert (await _expire(db, pusher)()).notices == 0
    row = await _row(db, eid)
    assert row.status == "approved" and row.notice_cmd_id is not None  # the parent did say yes
    notice = next(c for c in await _commands(db) if c.id == row.notice_cmd_id)
    assert (notice.kind, notice.args) == (
        "request_decided",
        {"request_id": str(eid), "decision": "rejected", "reason_code": "not_delivered"},
    )
    assert len(pusher.sent) == 1


async def _unbind(db: Database, family: Family) -> None:
    """The parent removes the child from the PC (T-094): its ``device_profile`` row goes."""
    async with db.sessions() as session, session.begin():
        await session.execute(delete(DeviceProfile).where(DeviceProfile.device_id == family.device_id))


async def test_nt3_skipped_notices_do_not_keep_the_worker_busy(db: Database, seed: Seed) -> None:
    """A full batch of follow-ups that cannot be sent (child moved off the PC) waits for the next interval."""
    family = await seed()
    await _undelivered_approval(db, family)
    await _unbind(db, family)
    report = await _expire(db, RecordingPusher(), batch=1)()
    assert report == ExpiryReport(expired=0, notices=0, more=False)


async def test_nt3_approval_ended_by_unbinding_still_sends_not_delivered_after_rebind(db: Database, seed: Seed) -> None:
    """Unbinding stores ``expired`` on the grant (T-112); the child is still told once it is bound again."""
    family = await seed()
    await _undelivered_approval(db, family)
    await _unbind(db, family)
    async with SqlUnitOfWork(db.sessions, FixedClock(NOW)) as uow:
        assert await uow.commands.expire_pending(family.device_id, family.child_id) == 1
        await uow.commit()
    assert (await _expire(db, RecordingPusher())()).notices == 0  # the PC does not serve the child
    async with SqlUnitOfWork(db.sessions, FixedClock(NOW)) as uow:
        assert await uow.profiles.bind(family.device_id, family.child_id, NOW)
        await uow.commit()
    assert (await _expire(db, RecordingPusher())()).notices == 1
    assert (await _expire(db, RecordingPusher())()).notices == 0


# ---- worker ------------------------------------------------------------------------------------
class _Stop(BaseException):
    """Ends the loop in a test, like cancellation does in the server."""


async def test_nt3_worker_survives_a_failed_round() -> None:
    calls: list[str] = []
    sleeps: list[float] = []

    async def expire() -> ExpiryReport:
        calls.append("round")
        if len(calls) == 1:
            raise RuntimeError("database is locked")
        if len(calls) == 2:
            return ExpiryReport(expired=500, notices=0, more=True)  # a full batch: next round at once
        return ExpiryReport(expired=0, notices=0, more=False)

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == 3:
            raise _Stop

    with capture_logs() as logs, pytest.raises(_Stop):
        await RequestExpiryWorker(expire, 60, sleep).run()
    assert calls == ["round"] * 3
    assert sleeps == [60, 60, 60]  # first wait, after the failure, after the empty round; none after `more`
    assert [log["event"] for log in logs] == ["request_expiry_round_failed"]
