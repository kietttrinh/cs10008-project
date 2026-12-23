"""Phase 1 of account deletion: ``RequestAccountDeletion`` and the login refusal (F5, spec T-046, T-085 §3.10).

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import base64
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import sign
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.login import (
    CurrentSession,
    InvalidCredentials,
    NotAuthenticated,
    PasswordLogin,
    new_unknown_account_throttle,
)
from ogk_server.application.operator import DELETION_REQUESTED, DeletionStatus, RequestAccountDeletion
from ogk_server.application.ports import EncryptedColumn
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.sessions import SessionIdService
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import (
    AuditLog,
    Device,
    DeviceProfile,
    DeviceRemoval,
    EnrollCode,
    Parent,
    ParentSession,
)
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import func, select, update

if TYPE_CHECKING:
    from conftest import AddSibling, Family, Seed

KEY = Ed25519PrivateKey.generate()
EMAIL = "lan@ogk.example"
RIGHT_PW = "correct horse battery"  # test-only
HASHER = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


class _Signer:
    kid = "srv-test"

    def sign(self, body: dict[str, object]) -> bytes:
        return base64.b64decode(sign(KEY, body, self.kid).sig)


class _NoCipher:
    def encrypt(self, column: EncryptedColumn, row_id: uuid.UUID, plaintext: str) -> str:
        raise AssertionError("deprovision has no actor_display")

    def decrypt(self, column: EncryptedColumn, row_id: uuid.UUID, stored: str) -> str:
        raise AssertionError("deprovision has no actor_display")


class _Emails:
    """Every email hashes to the seeded family's ``email_hash``; any other text to an unknown one."""

    def __init__(self, known: str) -> None:
        self.known = known

    def hash(self, email: str) -> str:
        return self.known if email == EMAIL else "0" * 64


SIGNER = CommandSigner(_Signer(), _NoCipher())


async def _email_hash(db: Database, family: Family) -> str:
    async with db.sessions() as session:
        return str(await session.scalar(select(Parent.email_hash).where(Parent.id == family.parent_id)))


async def _request(
    db: Database, clock: FixedClock, family: Family, confirm: bool, email: str = EMAIL
) -> DeletionStatus:
    emails = _Emails(await _email_hash(db, family))
    use_case = RequestAccountDeletion(SqlUnitOfWork(db.sessions, clock), SIGNER, emails, clock, "alice")
    return await use_case(email, confirm)


async def _count(db: Database, table: type) -> int:
    async with db.sessions() as session:
        return int(await session.scalar(select(func.count()).select_from(table)) or 0)


async def _session(db: Database, family: Family, clock: FixedClock) -> None:
    async with db.sessions() as session, session.begin():
        session.add(
            ParentSession(
                id_hash=uuid.uuid4().hex * 2, parent_id=family.parent_id,
                expires_at=clock.wall() + timedelta(hours=1), csrf_secret="c" * 64,
            )
        )  # fmt: skip


async def _code(db: Database, family: Family, clock: FixedClock, used: bool) -> None:
    async with db.sessions() as session, session.begin():
        session.add(
            EnrollCode(
                code_hash=uuid.uuid4().hex * 2, child_id=family.child_id, created_at=clock.wall(),
                expires_at=clock.wall() + timedelta(minutes=10), used_at=clock.wall() if used else None,
            )
        )  # fmt: skip


async def test_f5_delete_account_dry_run_changes_nothing(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    await add_sibling(family)
    await _session(db, family, clock)
    status = await _request(db, clock, family, confirm=False)
    assert (status.found, status.children, status.devices, status.waiting, status.requested) == (
        True, 2, 1, (family.device_id,), False,
    )  # fmt: skip
    assert (await _count(db, ParentSession), await _count(db, DeviceProfile), await _count(db, AuditLog)) == (1, 2, 0)
    async with db.sessions() as session:
        assert await session.scalar(select(Parent.deletion_requested_at)) is None


async def test_f5_delete_account_two_phases(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    """Phase 1: one transaction marks, ends sessions and unused codes, unbinds each child with a deprovision."""
    family = await seed()
    sibling = await add_sibling(family)
    await _session(db, family, clock)
    await _code(db, family, clock, used=False)
    await _code(db, family, clock, used=True)
    status = await _request(db, clock, family, confirm=True)
    assert (status.requested, status.marked_now, status.waiting) == (True, True, (family.device_id,))
    async with db.sessions() as session:
        assert await session.scalar(select(Parent.deletion_requested_at)) == clock.wall()
        removals = {(r.child_id, r.last_cmd_id is not None) for r in await session.scalars(select(DeviceRemoval))}
        (audit,) = (await session.scalars(select(AuditLog))).all()
    assert removals == {(family.child_id, True), (sibling, True)}
    assert (await _count(db, ParentSession), await _count(db, DeviceProfile), await _count(db, EnrollCode)) == (0, 0, 1)
    assert (audit.action, audit.target, audit.actor_role, audit.ip) == (
        DELETION_REQUESTED, f"parent:{family.parent_id}", "system", None,
    )  # fmt: skip
    assert audit.new_value == {"devices": 1, "via": "cli", "operator": "alice"}


async def test_f5_delete_account_again_reports_waiting_devices(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    await _request(db, clock, family, confirm=True)
    again = await _request(db, clock, family, confirm=True)
    assert (again.marked_now, again.waiting, again.nothing_to_do) == (False, (family.device_id,), False)
    assert await _count(db, AuditLog) == 1  # audited once


async def test_f5_delete_account_unknown_and_finished_print_the_same(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    family = await seed()
    unknown = await _request(db, clock, family, confirm=True, email="nobody@ogk.example")
    assert unknown.nothing_to_do and not unknown.found
    await _request(db, clock, family, confirm=True)
    async with db.sessions() as session, session.begin():  # every device revoked meanwhile
        await session.execute(update(Device).values(status="revoked"))
    finished = await _request(db, clock, family, confirm=True)
    assert finished.nothing_to_do


async def test_f5_delete_account_revokes_an_idle_pc_with_nothing_left(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    family = await seed()
    async with db.sessions() as session, session.begin():
        await session.execute(DeviceProfile.__table__.delete())  # an idle PC that already cleaned up
    status = await _request(db, clock, family, confirm=True)
    assert (status.waiting, status.marked_now, status.nothing_to_do) == ((), True, False)
    async with db.sessions() as session:
        assert await session.scalar(select(Device.status)) == "revoked"


# --- login after phase 1 ------------------------------------------------------------------------


@pytest.fixture
async def account(db: Database, seed: Seed) -> Family:
    family = await seed()
    pw_hash = HASHER.hash(RIGHT_PW)
    async with db.sessions() as session, session.begin():
        await session.execute(update(Parent).where(Parent.id == family.parent_id).values(pw_hash=pw_hash))
    return family


def _login(db: Database, clock: FixedClock, known: str) -> PasswordLogin:
    return PasswordLogin(
        SqlUnitOfWork(db.sessions, clock),
        SqlUnitOfWork(db.read_sessions, clock, read_only=True),
        PasswordService(HASHER),
        _Emails(known),
        SessionIdService(),
        new_unknown_account_throttle(clock),
        clock,
    )


async def test_f5_login_refused_after_deletion_request(db: Database, clock: FixedClock, account: Family) -> None:
    known = await _email_hash(db, account)
    assert (await _login(db, clock, known)(EMAIL, RIGHT_PW)).sid  # works before
    await _request(db, clock, account, confirm=True)
    with pytest.raises(InvalidCredentials):
        await _login(db, clock, known)(EMAIL, RIGHT_PW)
    assert await _count(db, ParentSession) == 0


async def test_f5_session_insert_refused_for_a_marked_account(db: Database, clock: FixedClock, account: Family) -> None:
    """A login verified before phase 1 committed cannot create its session afterwards (compare-and-set)."""
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        parent = await uow.parents.get_by_email_hash(await _email_hash(db, account))
    assert parent is not None
    await _request(db, clock, account, confirm=True)
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        added = await uow.sessions.add_if_hash_matches(
            parent.id, parent.pw_hash, "a" * 64, clock.wall() + timedelta(hours=1), "c" * 64, now=clock.wall()
        )
    assert added is False


async def test_f5_existing_session_of_a_marked_account_is_refused(
    db: Database, clock: FixedClock, account: Family
) -> None:
    ids = SessionIdService()
    sid, id_hash = ids.new()
    async with db.sessions() as session, session.begin():
        session.add(
            ParentSession(
                id_hash=id_hash, parent_id=account.parent_id, expires_at=clock.wall() + timedelta(hours=1),
                csrf_secret="c" * 64,
            )
        )  # fmt: skip
        await session.execute(update(Parent).values(deletion_requested_at=clock.wall()))
    current = CurrentSession(
        SqlUnitOfWork(db.sessions, clock), SqlUnitOfWork(db.read_sessions, clock, read_only=True), ids, clock
    )
    with pytest.raises(NotAuthenticated):
        await current(sid)
