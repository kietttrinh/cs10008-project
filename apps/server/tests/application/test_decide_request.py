"""DecideRequest on the real SQLite unit of work: decision, command and audit in one transaction, push after.

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import asyncio
import sqlite3
import uuid
from contextlib import closing
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import verify
from ogk_core.protocol.messages import ChildRequestUpload, CommandBody, SignedEnvelope
from ogk_server.application import rule_changes
from ogk_server.application.catalog import Catalog, CatalogEntry, Nt6List
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.decide_request import DecideRequest
from ogk_server.application.ports import Actor, DeviceRecord, EncryptedColumn, NotFound
from ogk_server.application.presets import PresetCatalog
from ogk_server.application.publish_policy import PublishPolicy
from ogk_server.application.requests import RequestRefused, SubmitRequest
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, ChildRequest, Command, Device, DeviceProfile, Policy
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from sqlalchemy import delete, func, select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, Seed

KID = "srv-2026-12"
KEY = Ed25519PrivateKey.generate()
IP = "203.0.113.9"
CREATED = datetime(2026, 12, 22, 10, 0, 0, tzinfo=UTC)
NOW = CREATED + timedelta(minutes=3, microseconds=500)


class _Cipher:
    def encrypt(self, column: EncryptedColumn, row_id: uuid.UUID, plaintext: str) -> str:
        assert column is EncryptedColumn.COMMAND_ACTOR_DISPLAY
        return f"enc:{row_id}:{plaintext}"

    def decrypt(self, column: EncryptedColumn, row_id: uuid.UUID, stored: str) -> str:
        assert column is EncryptedColumn.COMMAND_ACTOR_DISPLAY
        return stored.removeprefix(f"enc:{row_id}:")


class RecordingPusher:
    """Remembers each push and how many command rows another connection could see right then."""

    def __init__(self, db: Database) -> None:
        self._path = str(db.engine.url.database)
        self.sent: list[tuple[uuid.UUID, SignedEnvelope]] = []
        self.rows_at_push: list[int] = []

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        with closing(sqlite3.connect(self._path)) as other:  # sees committed rows only
            self.rows_at_push.append(other.execute("SELECT count(*) FROM command").fetchone()[0])
        self.sent.append((device_id, envelope))
        return True


class RecordingNudger:
    def __init__(self) -> None:
        self.calls: list[tuple[uuid.UUID, int]] = []

    async def policy_published(self, child_id: uuid.UUID, version: int) -> None:
        self.calls.append((child_id, version))


PRESETS = PresetCatalog(Catalog((CatalogEntry("arcade.exe", "app", "games", "block"),)), Nt6List(frozenset()))


async def _unbind(db: Database, family: Family) -> None:
    """The parent removes the child from the PC (T-094): its ``device_profile`` row goes."""
    async with db.sessions() as session, session.begin():
        await session.execute(delete(DeviceProfile).where(DeviceProfile.device_id == family.device_id))


def _decide(
    db: Database,
    pusher: RecordingPusher,
    *,
    now: datetime = NOW,
    nudger: RecordingNudger | None = None,
) -> DecideRequest:
    clock = FixedClock(now)
    policy_signer = Ed25519PolicySigner(SigningKey(KID, KEY))
    uow = SqlUnitOfWork(db.sessions, clock)
    return DecideRequest(
        uow,
        CommandSigner(policy_signer, _Cipher()),
        pusher,
        _Cipher(),
        clock,
        PublishPolicy(uow, policy_signer, nudger or RecordingNudger(), clock),
        PRESETS,
    )


async def _request(db: Database, family: Family, kind: str = "more_time", subject: str = "games.example") -> uuid.UUID:
    eid = uuid.uuid4()
    fields: dict[str, object] = {"minutes": 15, "reason": "homework"} if kind == "more_time" else {"subject": subject}
    async with db.sessions() as session, session.begin():
        session.add(
            ChildRequest(
                eid=eid, child_id=family.child_id, device_id=family.device_id, kind=kind, created_at=CREATED, **fields
            )
        )
    return eid


async def _row(db: Database, eid: uuid.UUID) -> ChildRequest:
    async with db.read_sessions() as session:
        return (await session.execute(select(ChildRequest).where(ChildRequest.eid == eid))).scalar_one()


async def _commands(db: Database) -> list[Command]:
    async with db.read_sessions() as session:
        return list((await session.execute(select(Command).order_by(Command.created_at))).scalars())


async def _audit(db: Database) -> list[AuditLog]:
    async with db.read_sessions() as session:
        return list((await session.execute(select(AuditLog).order_by(AuditLog.seq))).scalars())


def _parent(family: Family) -> Actor:
    return Actor.parent(family.parent_id, "Mẹ")


def _body(envelope: SignedEnvelope) -> CommandBody:
    return CommandBody.model_validate(verify({KID: KEY.public_key()}, envelope))


async def test_nt3_reject_stores_decision_command_and_audit(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family)
    pusher = RecordingPusher(db)
    result = await _decide(db, pusher)(_parent(family), family.child_id, eid, "rejected", IP)
    row = await _row(db, eid)
    [cmd] = await _commands(db)
    assert (result.status, result.cmd_id, result.pushed) == ("rejected", cmd.id, True)
    assert (row.status, row.decision_code, row.cmd_id, row.decided_at) == (
        "rejected", "by_parent", cmd.id, NOW.replace(microsecond=0),
    )  # fmt: skip
    assert (cmd.kind, cmd.device_id, cmd.child_id, cmd.created_by) == (
        "request_decided", family.device_id, family.child_id, family.parent_id,
    )  # fmt: skip
    assert cmd.args == {"request_id": str(eid), "decision": "rejected", "reason_code": "by_parent"}
    assert cmd.not_after - cmd.created_at == timedelta(hours=12)
    [audit] = await _audit(db)
    assert (audit.action, audit.target, audit.actor_id, audit.ip) == (
        "request.rejected", f"child:{family.child_id}", family.parent_id, IP,
    )  # fmt: skip
    assert audit.new_value == {
        "kind": "more_time", "request_id": str(eid), "device_id": str(family.device_id), "cmd_id": str(cmd.id),
    }  # fmt: skip
    assert pusher.rows_at_push == [1]  # pushed after the commit
    body = _body(pusher.sent[0][1])
    assert (body.kind, body.args.request_id, body.args.decision, body.actor_display) == (
        "request_decided", str(eid), "rejected", "Mẹ",
    )  # fmt: skip


async def test_nt3_approve_more_time_sends_add_minutes_with_request_id(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family)
    pusher = RecordingPusher(db)
    result = await _decide(db, pusher)(_parent(family), family.child_id, eid, "approved", IP)
    [cmd] = await _commands(db)
    assert (cmd.kind, cmd.args, cmd.not_after - cmd.created_at) == (
        "add_minutes", {"minutes": 15, "request_id": str(eid)}, timedelta(minutes=5),
    )  # fmt: skip
    assert (await _row(db, eid)).cmd_id == cmd.id == result.cmd_id
    [audit] = await _audit(db)
    assert (audit.action, audit.new_value["minutes"], audit.new_value["cmd_id"]) == (
        "request.approved", 15, str(cmd.id),
    )  # fmt: skip
    body = _body(pusher.sent[0][1])
    assert (body.kind, body.args.minutes, body.args.request_id) == ("add_minutes", 15, str(eid))


async def _latest_policy(db: Database) -> Policy:
    async with db.read_sessions() as session:
        return (await session.execute(select(Policy).order_by(Policy.version.desc()).limit(1))).scalar_one()


async def test_nt3_approve_wrong_block_allows_domain(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family, "wrong_block")
    nudger, pusher = RecordingNudger(), RecordingPusher(db)
    await _decide(db, pusher, nudger=nudger)(_parent(family), family.child_id, eid, "approved", IP)
    [cmd] = await _commands(db)
    assert (cmd.kind, cmd.args["decision"], cmd.args["reason_code"]) == ("request_decided", "approved", "by_parent")
    policy = await _latest_policy(db)
    assert policy.body["domains"] == [{"suffix": "games.example", "category": "uncategorized", "verdict": "allow"}]
    assert policy.body["set_by"]["display"] == "Mẹ"  # NT4: the child sees who allowed it
    actions = [a.action for a in await _audit(db)]
    assert actions[-1] == "request.approved" and len(actions) >= 2  # the rule rows of the change come first
    assert (await _audit(db))[-1].new_value["policy_version"] == policy.version == 1
    assert nudger.calls == [(family.child_id, 1)]


async def test_nt3_approve_wrong_block_allows_app_by_name(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family, "wrong_block", subject="arcade.exe")
    await _decide(db, RecordingPusher(db))(_parent(family), family.child_id, eid, "approved", IP)
    assert (await _latest_policy(db)).body["apps"] == [
        {"sha256": None, "name": "arcade.exe", "category": "games", "verdict": "allow"}
    ]


async def test_nt3_reject_wrong_block_changes_no_policy(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family, "wrong_block")
    nudger = RecordingNudger()
    await _decide(db, RecordingPusher(db), nudger=nudger)(_parent(family), family.child_id, eid, "rejected", IP)
    async with db.read_sessions() as session:
        assert await session.scalar(select(func.count()).select_from(Policy)) == 0
    assert nudger.calls == []


async def test_nt3_approve_wrong_block_rule_limit_writes_nothing(
    db: Database, seed: Seed, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rule_changes, "MAX_CUSTOM_DOMAINS", 0)
    family = await seed()
    eid = await _request(db, family, "wrong_block")
    with pytest.raises(rule_changes.RuleLimitReached):
        await _decide(db, RecordingPusher(db))(_parent(family), family.child_id, eid, "approved", IP)
    assert (await _row(db, eid)).status == "pending"
    assert (await _commands(db), await _audit(db)) == ([], [])


async def test_nt3_decision_is_idempotent(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family)
    pusher = RecordingPusher(db)
    first = await _decide(db, pusher)(_parent(family), family.child_id, eid, "approved", IP)
    again = await _decide(db, pusher)(_parent(family), family.child_id, eid, "approved", IP)
    assert (again.status, again.cmd_id, again.pushed) == ("approved", first.cmd_id, False)
    assert (len(await _commands(db)), len(await _audit(db)), len(pusher.sent)) == (1, 1, 1)


async def test_nt3_second_different_decision_is_409(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family)
    await _decide(db, RecordingPusher(db))(_parent(family), family.child_id, eid, "rejected", IP)
    with pytest.raises(RequestRefused) as refused:
        await _decide(db, RecordingPusher(db))(_parent(family), family.child_id, eid, "approved", IP)
    assert (refused.value.status, refused.value.code, refused.value.extra) == (
        409, "request_closed", {"request_status": "rejected"},
    )  # fmt: skip


async def test_nt3_concurrent_decisions_one_wins(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family)
    pusher = RecordingPusher(db)
    results = await asyncio.gather(
        _decide(db, pusher)(_parent(family), family.child_id, eid, "approved", IP),
        _decide(db, pusher)(_parent(family), family.child_id, eid, "rejected", IP),
        return_exceptions=True,
    )
    assert sorted(type(r).__name__ for r in results) == ["DecideResult", "RequestRefused"]
    assert (len(await _commands(db)), len(await _audit(db)), len(pusher.sent)) == (1, 1, 1)


async def test_nt3_late_approve_is_refused(db: Database, seed: Seed) -> None:
    """Past 30 minutes the request is closed even if the worker has not run: expired in the same transaction."""
    family = await seed()
    eid = await _request(db, family)
    pusher = RecordingPusher(db)
    late = CREATED + timedelta(minutes=30)
    with pytest.raises(RequestRefused) as refused:
        await _decide(db, pusher, now=late)(_parent(family), family.child_id, eid, "approved", IP)
    assert (refused.value.code, refused.value.extra) == ("request_closed", {"request_status": "rejected"})
    row = await _row(db, eid)
    [cmd] = await _commands(db)
    assert (row.status, row.decision_code, row.cmd_id) == ("rejected", "expired", cmd.id)
    assert (cmd.kind, cmd.created_by, cmd.actor_display_enc) == ("request_decided", None, None)
    assert cmd.args == {"request_id": str(eid), "decision": "rejected", "reason_code": "expired"}
    assert await _audit(db) == []  # an expiry is nobody's decision
    assert len(pusher.sent) == 1


async def test_nt3_report_lives_24_hours(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family, "wrong_block")
    at = CREATED + timedelta(hours=23, minutes=59)
    assert (
        await _decide(db, RecordingPusher(db), now=at)(_parent(family), family.child_id, eid, "rejected", IP)
    ).status == "rejected"


async def test_nt3_approve_with_device_gone_is_409(db: Database, seed: Seed) -> None:
    family = await seed()
    eid = await _request(db, family)
    await _unbind(db, family)  # review #142: an unbind between the request and the approval
    for revoked in (False, True):
        if revoked:  # then: the device itself is revoked
            async with db.sessions() as session, session.begin():
                (await session.get_one(Device, family.device_id)).status = "revoked"
        with pytest.raises(RequestRefused) as refused:
            await _decide(db, RecordingPusher(db))(_parent(family), family.child_id, eid, "approved", IP)
        assert (refused.value.status, refused.value.code) == (409, "device_unavailable")
        assert (await _row(db, eid)).status == "pending"
    result = await _decide(db, RecordingPusher(db))(_parent(family), family.child_id, eid, "rejected", IP)
    assert (result.status, result.cmd_id, result.pushed) == ("rejected", None, False)
    assert await _commands(db) == []
    assert [a.action for a in await _audit(db)] == ["request.rejected"]


async def test_nt3_decision_idor_404(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    eid = await _request(db, family)
    for actor, child_id in (
        (_parent(other), family.child_id),
        (_parent(other), other.child_id),
        (_parent(family), other.child_id),
        (Actor.system(), family.child_id),
        (Actor.child_view(family.child_id), family.child_id),
    ):
        with pytest.raises(NotFound):
            await _decide(db, RecordingPusher(db))(actor, child_id, eid, "approved", IP)
    async with db.read_sessions() as session:
        assert await session.scalar(select(func.count()).select_from(Command)) == 0
    assert (await _row(db, eid)).status == "pending"


async def test_nt3_decision_in_the_same_second_as_the_request(db: Database, seed: Seed) -> None:
    """Review #142: a request sent at 10:00:00.7 and decided at 10:00:00.9 is a 200, not a 500.

    The decision time is cut to whole seconds (signed times round-trip), so the request time is too;
    otherwise ``decided_at`` (10:00:00) would come before ``created_at`` and break ``decided_after_created``.
    """
    family = await seed()
    sent = CREATED + timedelta(microseconds=700_000)
    upload = ChildRequestUpload.model_validate(
        {
            "eid": str(uuid.uuid4()),
            "child_id": str(family.child_id),
            "kind": "more_time",
            "minutes": 15,
            "reason": "other",
        }
    )
    clock = FixedClock(sent)
    device = DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")
    signer = CommandSigner(Ed25519PolicySigner(SigningKey(KID, KEY)), _Cipher())
    await SubmitRequest(SqlUnitOfWork(db.sessions, clock), signer, RecordingPusher(db), _Cipher(), clock)(
        device, upload
    )
    eid = uuid.UUID(upload.eid)
    assert (await _row(db, eid)).created_at == CREATED
    decided = sent + timedelta(microseconds=200_000)
    result = await _decide(db, RecordingPusher(db), now=decided)(_parent(family), family.child_id, eid, "approved", IP)
    assert result.status == "approved"
    assert (await _row(db, eid)).decided_at == CREATED


@pytest.mark.parametrize("decision", ["approved", "rejected"])
async def test_nt3_decision_after_the_server_clock_stepped_back(db: Database, seed: Seed, decision: str) -> None:
    """Review #142 round 2: NTP steps the clock back 5 s after the request; the decision is a 200, not a 500.

    The stored ``decided_at`` is clamped to the request's ``created_at``, so ``decided_after_created``
    holds; the command is stamped with the same time.
    """
    family = await seed()
    eid = await _request(db, family)
    stepped_back = CREATED - timedelta(seconds=5)
    result = await _decide(db, RecordingPusher(db), now=stepped_back)(
        _parent(family), family.child_id, eid, decision, IP
    )
    assert result.status == decision
    assert (await _row(db, eid)).decided_at == CREATED
    [cmd] = await _commands(db)
    assert cmd.created_at == CREATED
