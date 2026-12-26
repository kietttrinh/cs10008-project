"""Operator use cases (spec T-050 §2 "Operator CLI"): list, revoke a device, unlock a parent; reset the
mail limits of one address (spec T-085 §2.3).

Owner: SV-Server · Task: T-050, T-085
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.operator import ListDevices, ResetMailLimits, RevokeDevice, UnlockParent, operator_note
from ogk_server.application.ports import Actor, DeviceSummary, NotFound
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Device, Parent, PasswordReset, RefreshToken, SignupRequest
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import select, update

if TYPE_CHECKING:
    from conftest import Seed

EMAILS = EmailHasher(b"\x07" * 32)


def _uow(db: Database, clock: FixedClock) -> SqlUnitOfWork:
    return SqlUnitOfWork(db.sessions, clock)


async def _all(db: Database, model: type) -> list:  # type: ignore[type-arg]
    async with db.sessions() as session:
        return list((await session.scalars(select(model))).all())


async def test_operator_list_devices_shows_id_status_last_seen_only(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    active, revoked = await seed(), await seed(device_status="revoked")
    devices = await ListDevices(SqlUnitOfWork(db.read_sessions, clock, read_only=True))()
    assert sorted(devices, key=lambda d: d.status) == [
        DeviceSummary(active.device_id, "active", None),
        DeviceSummary(revoked.device_id, "revoked", None),
    ]
    assert set(DeviceSummary.__dataclass_fields__) == {"id", "status", "last_seen"}


async def test_only_the_system_actor_lists_devices(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    async with _uow(db, clock) as u:
        with pytest.raises(NotFound):
            await u.devices.list_all(Actor.parent(family.parent_id))


async def test_operator_revoke_device_deletes_tokens_and_audits(db: Database, clock: FixedClock, seed: Seed) -> None:
    family, other = await seed(), await seed()
    async with db.sessions() as session, session.begin():
        for device_id, token in ((family.device_id, "a"), (other.device_id, "b")):
            session.add(
                RefreshToken(
                    token_hash=token * 64,
                    device_id=device_id,
                    family_id=uuid.uuid4(),
                    expires_at=clock.wall() + timedelta(days=30),
                )
            )
    assert await RevokeDevice(_uow(db, clock), "alice")(family.device_id) is True
    devices = {d.id: d.status for d in await _all(db, Device)}
    assert devices == {family.device_id: "revoked", other.device_id: "active"}
    assert [t.device_id for t in await _all(db, RefreshToken)] == [other.device_id]
    (row,) = await _all(db, AuditLog)
    assert (row.actor_role, row.actor_id, row.ip, row.action, row.target) == (
        "system",
        None,
        None,
        "device.revoked",
        f"device:{family.device_id}",
    )
    assert row.new_value == {"via": "cli", "operator": "alice"}


async def test_revoking_twice_or_an_unknown_device_writes_nothing(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    revoke = RevokeDevice(_uow(db, clock), "alice")
    assert await revoke(family.device_id) is True
    assert await revoke(family.device_id) is False
    assert await revoke(uuid.uuid4()) is False
    assert len(await _all(db, AuditLog)) == 1


async def test_operator_unlock_parent_clears_the_lock_only(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    async with db.sessions() as session, session.begin():
        await session.execute(
            update(Parent)
            .where(Parent.id == family.parent_id)
            .values(
                email_hash=EMAILS.hash("lan@ogk.example"),
                failed_logins=3,
                locked_until=clock.wall() + timedelta(minutes=10),
                totp_secret_enc="t",
            )
        )
    await UnlockParent(_uow(db, clock), EMAILS, "bob")("LAN@ogk.example")
    (parent,) = await _all(db, Parent)
    assert (parent.failed_logins, parent.locked_until, parent.totp_secret_enc) == (0, None, "t")
    assert [d.status for d in await _all(db, Device)] == ["active"]  # never touches the child's PC
    (row,) = await _all(db, AuditLog)
    assert (row.action, row.target, row.new_value) == (
        "account.unlocked",
        f"parent:{family.parent_id}",
        {"via": "cli", "operator": "bob"},
    )


async def test_unlock_of_an_unknown_email_writes_nothing(db: Database, clock: FixedClock, seed: Seed) -> None:
    await seed()
    await UnlockParent(_uow(db, clock), EMAILS, "bob")("nobody@ogk.example")
    assert await _all(db, AuditLog) == []


@pytest.mark.parametrize(
    ("sudo_user", "operator"),
    [
        ("alice", "alice"),
        ("svc_ogk-2", "svc_ogk-2"),
        (None, None),
        ("", None),
        ("Robert'); --", None),
        ("a" * 40, None),
    ],
)
def test_cli_audit_names_operator(sudo_user: str | None, operator: str | None) -> None:
    """The Linux user from SUDO_USER, only if it looks like one (it goes into the hash-chained log)."""
    assert operator_note(sudo_user) == {"via": "cli", "operator": operator}


async def _reset_rows(db: Database, clock: FixedClock, parent_id: uuid.UUID) -> str:
    """20 resets in the last 24 hours: 19 spent (used or expired) and a live last one; its token hash."""
    async with _uow(db, clock) as u:
        for n in range(20):
            created = clock.wall() - timedelta(minutes=5 * (20 - n))
            await u.password_resets.add(parent_id, f"{n:064x}", created, created + timedelta(minutes=5))
        live = clock.wall() - timedelta(minutes=1)
        await u.password_resets.add(parent_id, "f" * 64, live, live + timedelta(minutes=5))
        await u.commit()
    return "f" * 64


async def test_cli_reset_limit_clears_counters_keeps_live_link(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    async with db.sessions() as session, session.begin():
        await session.execute(
            update(Parent).where(Parent.id == family.parent_id).values(email_hash=EMAILS.hash("lan@ogk.example"))
        )
    live = await _reset_rows(db, clock, family.parent_id)
    await ResetMailLimits(_uow(db, clock), EMAILS, clock, "bob")("LAN@ogk.example")
    assert [r.token_hash for r in await _all(db, PasswordReset)] == [live]
    (row,) = await _all(db, AuditLog)
    assert (row.action, row.actor_role, row.target, row.ip, row.new_value) == (
        "account.mail_limits_reset",
        "system",
        f"parent:{family.parent_id}",
        None,
        {"via": "cli", "operator": "bob"},
    )


async def test_cli_reset_limit_signup_address(db: Database, clock: FixedClock) -> None:
    email_hash = EMAILS.hash("new@ogk.example")
    now = clock.wall()
    async with _uow(db, clock) as u:
        await u.signup_requests.add(uuid.uuid4(), email_hash, "e", "vi", "a" * 64, now - timedelta(hours=2), now)
        await u.signup_requests.add(uuid.uuid4(), email_hash, "e", "vi", "b" * 64, now, now + timedelta(minutes=15))
        await u.signup_requests.add(uuid.uuid4(), "c" * 64, "e", "vi", "c" * 64, now - timedelta(hours=2), now)
        await u.commit()
    await ResetMailLimits(_uow(db, clock), EMAILS, clock, None)("new@ogk.example")
    assert sorted(r.token_hash for r in await _all(db, SignupRequest)) == ["b" * 64, "c" * 64]  # live + other address
    (row,) = await _all(db, AuditLog)
    assert (row.action, row.target, row.new_value) == ("account.mail_limits_reset", "mail:signup", operator_note(None))
    assert "new@ogk.example" not in repr(row.new_value)
