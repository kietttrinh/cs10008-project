"""SendCommand on the real SQLite unit of work: stored + audited together, pushed only after the commit.

Owner: SV-Server · Task: T-044
"""

from __future__ import annotations

import sqlite3
import uuid
from contextlib import closing
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import verify
from ogk_core.protocol.messages import CommandBody, SignedEnvelope
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.ports import Actor, EncryptedColumn, NotFound
from ogk_server.application.send_command import SendCommand
from ogk_server.infra.bindings import SqlProfileBindings
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Command
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from sqlalchemy import func, select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Family, Seed

KID = "srv-2026-12"
KEY = Ed25519PrivateKey.generate()
IP = "203.0.113.9"
NOW = datetime(2026, 12, 19, 10, 0, 0, 987654, tzinfo=UTC)


class _Cipher:
    """Visible in the test: ``enc:<row id>:<name>``, so a missing decrypt or a wrong row id shows up (T-051 AAD)."""

    def encrypt(self, column: EncryptedColumn, row_id: uuid.UUID, plaintext: str) -> str:
        assert column is EncryptedColumn.COMMAND_ACTOR_DISPLAY
        return f"enc:{row_id}:{plaintext}"

    def decrypt(self, column: EncryptedColumn, row_id: uuid.UUID, stored: str) -> str:
        assert column is EncryptedColumn.COMMAND_ACTOR_DISPLAY
        prefix = f"enc:{row_id}:"
        assert stored.startswith(prefix)
        return stored.removeprefix(prefix)


class RecordingPusher:
    """Remembers what it was given and how many command rows another connection could see right then."""

    def __init__(self, db: Database) -> None:
        self._path = str(db.engine.url.database)
        self.sent: list[tuple[uuid.UUID, SignedEnvelope]] = []
        self.rows_at_push: list[int] = []
        self.result = True
        self.error: Exception | None = None

    def push(self, device_id: uuid.UUID, envelope: SignedEnvelope) -> bool:
        if self.error is not None:
            raise self.error
        with closing(sqlite3.connect(self._path)) as other:  # a second connection sees only committed rows
            self.rows_at_push.append(other.execute("SELECT count(*) FROM command").fetchone()[0])
        self.sent.append((device_id, envelope))
        return self.result


def _use_case(db: Database, pusher: RecordingPusher) -> SendCommand:
    signer = CommandSigner(Ed25519PolicySigner(SigningKey(KID, KEY)), _Cipher())
    return SendCommand(
        SqlUnitOfWork(db.sessions, FixedClock(NOW)),
        signer,
        pusher,
        SqlProfileBindings(db.read_sessions),
        _Cipher(),
        FixedClock(NOW),
    )


async def _count(db: Database, model: type) -> int:
    async with db.read_sessions() as session:
        return int(await session.scalar(select(func.count()).select_from(model)) or 0)


def _parent(family: Family, display: str | None = "Mẹ") -> Actor:
    return Actor.parent(family.parent_id, display)


async def test_f4_2_send_command_creates_row_and_audit(db: Database, seed: Seed) -> None:
    family = await seed()
    pusher = RecordingPusher(db)
    result = await _use_case(db, pusher)(_parent(family), family.device_id, family.child_id, "lock", None, IP)
    assert result.pushed is True
    assert result.not_after == datetime(2026, 12, 19, 10, 5, 0, tzinfo=UTC)  # whole seconds, 5 minutes
    async with db.read_sessions() as session:
        row = (await session.execute(select(Command))).scalar_one()
        audit = (await session.execute(select(AuditLog))).scalar_one()
    assert (row.id, row.status, row.child_id, row.created_by, row.args) == (
        result.cmd_id, "pending", family.child_id, family.parent_id, {},
    )  # fmt: skip
    assert (row.created_at, row.not_after) == (NOW.replace(microsecond=0), result.not_after)
    assert (audit.action, audit.target, audit.actor_id, audit.ip) == (
        "command.issued", f"child:{family.child_id}", family.parent_id, IP,
    )  # fmt: skip
    assert audit.new_value == {"kind": "lock", "device_id": str(family.device_id), "cmd_id": str(result.cmd_id)}


async def test_f4_2_send_command_audit_has_minutes(db: Database, seed: Seed) -> None:
    family = await seed()
    await _use_case(db, RecordingPusher(db))(_parent(family), family.device_id, family.child_id, "add_minutes", 15, IP)
    async with db.read_sessions() as session:
        audit = (await session.execute(select(AuditLog))).scalar_one()
        row = (await session.execute(select(Command))).scalar_one()
    assert audit.new_value is not None and audit.new_value["minutes"] == 15
    assert row.args == {"minutes": 15}


async def test_f4_2_send_command_actor_display(db: Database, seed: Seed) -> None:
    """The name is stored encrypted and signed in clear: from the session's Actor, nowhere else."""
    family = await seed()
    pusher = RecordingPusher(db)
    await _use_case(db, pusher)(_parent(family, "Mẹ"), family.device_id, family.child_id, "unlock", 30, IP)
    async with db.read_sessions() as session:
        row = (await session.execute(select(Command))).scalar_one()
    assert row.actor_display_enc == f"enc:{row.id}:Mẹ"  # sealed to its own command id
    [(_, envelope)] = pusher.sent
    body = CommandBody.model_validate(verify({KID: KEY.public_key()}, envelope))
    assert (body.actor_display, body.args.minutes, body.child_id) == ("Mẹ", 30, str(family.child_id))


async def test_f4_2_send_unlock_minutes_optional(db: Database, seed: Seed) -> None:
    family = await seed()
    pusher = RecordingPusher(db)
    await _use_case(db, pusher)(_parent(family), family.device_id, family.child_id, "unlock", None, IP)
    assert pusher.sent[0][1].body["args"] == {}


async def test_f4_2_send_command_without_a_display_name_signs_none(db: Database, seed: Seed) -> None:
    family = await seed()
    pusher = RecordingPusher(db)
    await _use_case(db, pusher)(_parent(family, None), family.device_id, family.child_id, "lock", None, IP)
    assert "actor_display" not in pusher.sent[0][1].body


@pytest.mark.parametrize(
    ("display", "signed"),
    [
        ("A" * 65, "A" * 64),  # longer than the agent's limit: cut, never refused (the PC must still lock)
        ("Ba Nội " + "ă" * 60, "Ba Nội " + "ă" * 57),  # counted in characters, not bytes
        ("  Mẹ  ", "Mẹ"),
        ("", None),
        ("   \t", None),  # a blank name is dropped: the agent shows its own fallback
    ],
    ids=["65_chars", "vietnamese_65_chars", "padded", "empty", "blank"],
)
async def test_f4_2_send_command_display_fits_the_agent(
    db: Database, seed: Seed, display: str, signed: str | None
) -> None:
    """Review #123 item 3: the agent drops a body whose name breaks 1–64 visible characters, with no ack."""
    family = await seed()
    pusher = RecordingPusher(db)
    await _use_case(db, pusher)(_parent(family, display), family.device_id, family.child_id, "lock", None, IP)
    [(_, envelope)] = pusher.sent
    body = CommandBody.model_validate(verify({KID: KEY.public_key()}, envelope))
    assert body.actor_display == signed
    async with db.read_sessions() as session:
        row = (await session.execute(select(Command))).scalar_one()
    assert row.actor_display_enc == (None if signed is None else f"enc:{row.id}:{signed}")


async def test_f4_2_send_command_idor_404(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    revoked = await seed(device_status="revoked")
    pusher = RecordingPusher(db)
    send = _use_case(db, pusher)
    cases = [
        (_parent(other), family.device_id, family.child_id),  # someone else's device
        (_parent(revoked), revoked.device_id, revoked.child_id),  # a revoked device
        (_parent(family), family.device_id, other.child_id),  # a child that is not bound to the device
        (_parent(family), uuid.uuid4(), family.child_id),  # no such device
        (Actor.system(), family.device_id, family.child_id),
        (Actor.child_view(family.child_id), family.device_id, family.child_id),
    ]
    for actor, device_id, child_id in cases:
        with pytest.raises(NotFound):
            await send(actor, device_id, child_id, "lock", None, IP)
    assert (await _count(db, Command), await _count(db, AuditLog), pusher.sent) == (0, 0, [])


async def test_f4_2_push_after_commit(db: Database, seed: Seed) -> None:
    """When the frame is queued the row is already committed: an ack can never beat its own row."""
    family = await seed()
    pusher = RecordingPusher(db)
    await _use_case(db, pusher)(_parent(family), family.device_id, family.child_id, "lock", None, IP)
    assert pusher.rows_at_push == [1]


async def test_f4_2_failed_push_keeps_the_command_for_the_heartbeat(db: Database, seed: Seed) -> None:
    family = await seed()
    pusher = RecordingPusher(db)
    pusher.error = RuntimeError("socket exploded")
    result = await _use_case(db, pusher)(_parent(family), family.device_id, family.child_id, "lock", None, IP)
    assert result.pushed is False
    assert await _count(db, Command) == 1


async def test_f4_2_not_connected_reports_pushed_false(db: Database, seed: Seed) -> None:
    family = await seed()
    pusher = RecordingPusher(db)
    pusher.result = False
    result = await _use_case(db, pusher)(_parent(family), family.device_id, family.child_id, "lock", None, IP)
    assert result.pushed is False
    assert await _count(db, Command) == 1
