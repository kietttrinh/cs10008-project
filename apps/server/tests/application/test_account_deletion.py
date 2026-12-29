"""Two-phase account deletion: ``RequestAccountDeletion``, the login refusal, phase 2 (F5, spec T-046, T-085 §3.10).

Owner: SV-Server · Task: T-046, T-125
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
from ogk_server.application.account_deletion import DELETION_REQUESTED, EraseAccount, close_account
from ogk_server.application.account_erasure import DATA_ERASED, erase_step
from ogk_server.application.command_envelope import CommandSigner
from ogk_server.application.login import (
    CurrentSession,
    InvalidCredentials,
    NotAuthenticated,
    PasswordLogin,
    new_unknown_account_throttle,
)
from ogk_server.application.operator import DeletionStatus, RequestAccountDeletion
from ogk_server.application.ports import Actor, EncryptedColumn, NotFound
from ogk_server.application.retention import ACCOUNT_DELETED, STEPS, ApplyRetention
from ogk_server.auth.passwords import PasswordService
from ogk_server.auth.sessions import SessionIdService
from ogk_server.infra.account_repos import ERASED
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import (
    AuditLog,
    Base,
    Child,
    ChildRequest,
    DailyRollup,
    Device,
    DeviceProfile,
    DeviceRemoval,
    EnrollCode,
    Parent,
    ParentSession,
    PasswordReset,
    Policy,
    RecoveryCode,
    SignupRequest,
    UsageEvent,
)
from ogk_server.infra.uow import SqlUnitOfWork
from sqlalchemy import func, select, update
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from conftest import AddHistory, AddPolicy, AddSibling, Family, Seed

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


async def _close(db: Database, clock: FixedClock, family: Family) -> None:
    """Step 1 alone, as if the server had stopped right after it."""
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        await close_account(uow, SIGNER, family.parent_id, clock.wall(), Actor.system(), None)
        await uow.commit()


async def _actions(db: Database) -> list[str]:
    async with db.sessions() as session:
        return list(await session.scalars(select(AuditLog.action).order_by(AuditLog.seq)))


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
    """Marks, ends sessions and codes, unbinds each child with a deprovision, then erases the data (T-125)."""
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
        audit, erased = (await session.scalars(select(AuditLog).order_by(AuditLog.seq))).all()
    assert removals == {(family.child_id, True), (sibling, True)}
    assert (await _count(db, ParentSession), await _count(db, DeviceProfile), await _count(db, EnrollCode)) == (0, 0, 0)
    assert (status.erased, erased.action, erased.target) == (True, DATA_ERASED, f"parent:{family.parent_id}")
    assert (audit.action, audit.target, audit.actor_role, audit.ip) == (
        DELETION_REQUESTED, f"parent:{family.parent_id}", "system", None,
    )  # fmt: skip
    assert audit.new_value == {"devices": 1, "via": "cli", "operator": "alice"}


async def _mail_links(db: Database, clock: FixedClock, parent_id: uuid.UUID, email_hash: str) -> None:
    """For one account and its email: a live and a used reset link, a live and an expired signup link."""
    now, later = clock.wall(), clock.wall() + timedelta(minutes=5)
    async with db.sessions() as session, session.begin():
        for used_at in (None, now):
            token = uuid.uuid4().hex * 2
            session.add(
                PasswordReset(parent_id=parent_id, token_hash=token, created_at=now, expires_at=later, used_at=used_at)
            )
        for expires_at in (later, now):  # the second one has just expired
            session.add(
                SignupRequest(
                    id=uuid.uuid4(), email_hash=email_hash, email_enc="x", locale="vi",
                    token_hash=uuid.uuid4().hex * 2, created_at=now - timedelta(minutes=10), expires_at=expires_at,
                )
            )  # fmt: skip


async def test_f5_delete_account_phase_one_deletes_live_mail_links(db: Database, clock: FixedClock, seed: Seed) -> None:
    """T-046 D8, T-085 §3.10, T-125: the account's reset links and the email's live signup link go."""
    family, other = await seed(), await seed()
    mine = await _email_hash(db, family)
    await _mail_links(db, clock, family.parent_id, mine)
    await _mail_links(db, clock, other.parent_id, await _email_hash(db, other))
    await _request(db, clock, family, confirm=False)
    assert (await _count(db, PasswordReset), await _count(db, SignupRequest)) == (4, 4)  # a dry run deletes nothing
    await _request(db, clock, family, confirm=True)
    async with db.sessions() as session:
        resets = (await session.scalars(select(PasswordReset))).all()
        signups = (await session.scalars(select(SignupRequest))).all()
    assert [r for r in resets if r.parent_id == family.parent_id] == []
    assert len([r for r in resets if r.parent_id == other.parent_id]) == 2
    assert [r.expires_at for r in signups if r.email_hash == mine] == [clock.wall()]
    assert [r.email_enc for r in signups if r.email_hash == mine] == [None]  # an expired link forgets the address
    assert [r.email_enc for r in signups if r.email_hash != mine] == ["x", "x"]


async def test_f5_delete_account_again_goes_on_with_a_stopped_erasure(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    family = await seed()
    await _close(db, clock, family)
    again = await _request(db, clock, family, confirm=True)
    assert (again.marked_now, again.waiting, again.nothing_to_do) == (False, (family.device_id,), False)
    assert again.erased
    assert await _actions(db) == [DELETION_REQUESTED, DATA_ERASED]  # each audited once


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


# --- phase 2: the retention step "accounts" --------------------------------------------------------


async def _retention(db: Database, clock: FixedClock) -> dict[str, int]:
    report = await ApplyRetention(SqlUnitOfWork(db.sessions, clock), clock)()
    return dict(report.counts)


async def _revoke_all(db: Database) -> None:
    async with db.sessions() as session, session.begin():
        await session.execute(update(Device).values(status="revoked"))


async def test_f5_delete_account_phase_two_waits_for_an_active_device(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    family = await seed()
    await _request(db, clock, family, confirm=True)
    assert (await _retention(db, clock))["accounts"] == 0
    assert (await _count(db, Parent), await _count(db, Device)) == (1, 1)


async def test_f5_delete_account_phase_two_cascade_and_audit(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling, add_history: AddHistory
) -> None:
    """Every device revoked: the parent row goes, and with it, by cascade, every row of the family."""
    family, other = await seed(), await seed()
    await add_sibling(family)
    await add_history(family, at=clock.wall(), events=3)
    await add_history(other, at=clock.wall())
    await _request(db, clock, family, confirm=True)
    async with db.sessions() as session, session.begin():
        await session.execute(update(Device).where(Device.parent_id == family.parent_id).values(status="revoked"))
    assert (await _retention(db, clock))["accounts"] == 1
    async with db.sessions() as session:
        assert list(await session.scalars(select(Parent.id))) == [other.parent_id]
        assert set(await session.scalars(select(Child.parent_id))) == {other.parent_id}
        assert set(await session.scalars(select(UsageEvent.child_id))) == {other.child_id}
        audit = (await session.scalars(select(AuditLog).order_by(AuditLog.seq))).all()
    for table in (Device, DailyRollup, ChildRequest):
        assert await _count(db, table) == 1  # the other family's only
    assert await _count(db, DeviceRemoval) == 0  # the family's two removals went with its device
    assert [a.action for a in audit] == [DELETION_REQUESTED, DATA_ERASED, ACCOUNT_DELETED]
    assert (audit[2].target, audit[2].actor_role, audit[2].new_value, audit[2].old_value) == (
        f"parent:{family.parent_id}", "system", None, None,
    )  # fmt: skip


async def test_f5_delete_account_phase_two_needs_the_mark(db: Database, clock: FixedClock, seed: Seed) -> None:
    """An account whose PCs were all revoked is not deleted unless the operator asked (phase 1)."""
    await seed()
    await _revoke_all(db)
    assert (await _retention(db, clock))["accounts"] == 0
    assert await _count(db, Parent) == 1


async def test_f5_delete_account_phase_two_runs_before_the_audit_step() -> None:
    names = [name for name, _ in STEPS]
    assert names.index("accounts") == len(names) - 2 and names[-1] == "audit"


async def test_f5_delete_account_phase_two_logs_no_pii(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    email_hash = await _email_hash(db, family)
    await _request(db, clock, family, confirm=True)
    await _revoke_all(db)
    with capture_logs() as logs:
        await _retention(db, clock)
    text = repr(logs)
    assert logs and logs[-1]["accounts"] == 1
    for secret in (EMAIL, email_hash, str(family.parent_id), str(family.child_id)):
        assert secret not in text


async def test_f5_delete_account_phase_two_repo_is_system_only(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    for actor in (Actor.parent(family.parent_id), Actor.child_view(family.child_id)):
        async with SqlUnitOfWork(db.sessions, clock) as uow:
            with pytest.raises(NotFound):
                await uow.parents.marked_without_active_device(10, actor)
            with pytest.raises(NotFound):
                await uow.parents.delete_marked(family.parent_id, actor)


async def test_f5_delete_account_phase_two_one_account_per_transaction(
    db: Database, clock: FixedClock, seed: Seed, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Security review L2: each cascade is its own short write transaction (SQLite's lock is shared)."""
    from ogk_server.infra.account_repos import SqlParentRepo

    families = [await seed(), await seed()]
    for family in families:
        await _request(db, clock, family, confirm=True)
    await _revoke_all(db)
    limits: list[int] = []
    original = SqlParentRepo.marked_without_active_device

    async def spy(self: SqlParentRepo, limit: int, actor: Actor) -> list[uuid.UUID]:
        limits.append(limit)
        return await original(self, limit, actor)

    monkeypatch.setattr(SqlParentRepo, "marked_without_active_device", spy)
    assert (await _retention(db, clock))["accounts"] == 2
    assert limits == [1, 1, 1]  # two accounts, then an empty batch


# --- the erasure (T-125) ---------------------------------------------------------------------------


async def _dump(db: Database) -> str:
    """Every value of every table as text, to look for leftovers."""
    async with db.sessions() as session:
        rows = [(await session.execute(select(table))).all() for table in Base.metadata.sorted_tables]
    return repr(rows)


async def _full_account(db: Database, clock: FixedClock, family: Family) -> list[str]:
    """Personal values in every place the account has them; returns what must not be found afterwards."""
    async with db.sessions() as session, session.begin():
        session.add(RecoveryCode(code_hash="d" * 64, parent_id=family.parent_id))
        parent = await session.get_one(Parent, family.parent_id)
        parent.totp_secret_enc, parent.totp_enabled_at, parent.totp_last_step = "TOTP-SEALED", clock.wall(), 77
        device = await session.get_one(Device, family.device_id)
        device.hostname_enc = "HOST-SEALED"
        child = await session.get_one(Child, family.child_id)
        return [
            parent.email_enc, parent.email_hash, parent.account_name_enc, "TOTP-SEALED", "HOST-SEALED",
            child.display_name_enc, child.birth_year_enc, "d" * 64,
        ]  # fmt: skip


async def test_f3_4_erasure_leaves_no_personal_data(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling, add_history: AddHistory, add_policy: AddPolicy
) -> None:
    family, other = await seed(), await seed()
    sibling = await add_sibling(family)
    for child_id in (family.child_id, sibling):
        await add_history(family, at=clock.wall(), events=7, child_id=child_id)
        await add_policy(child_id, 1)
    await add_history(other, at=clock.wall(), events=2)
    await _session(db, family, clock)
    await _mail_links(db, clock, family.parent_id, "e" * 64)
    secrets_ = await _full_account(db, clock, family)
    before = await _dump(db)
    assert all(secret in before for secret in secrets_)  # the search itself works
    await _close(db, clock, family)
    assert await EraseAccount(SqlUnitOfWork(db.sessions, clock), clock, batch=3)(family.parent_id)
    after = await _dump(db)
    assert [secret for secret in secrets_ if secret in after] == []
    for table, rows in ((Policy, 0), (RecoveryCode, 0), (ParentSession, 0), (PasswordReset, 0), (EnrollCode, 0)):
        assert await _count(db, table) == rows
    async with db.sessions() as session:  # the other family keeps everything
        assert list(await session.scalars(select(Child.id))) == [other.child_id]
        assert set(await session.scalars(select(UsageEvent.child_id))) == {other.child_id}
        assert (await session.get_one(Parent, other.parent_id)).pw_hash == "x"
        # the PC that has not answered yet keeps its row and one open removal per child
        removals = set(await session.scalars(select(DeviceRemoval.child_id)))
    assert removals == {family.child_id, sibling}
    assert [await _count(db, t) for t in (UsageEvent, DailyRollup, ChildRequest)] == [2, 1, 1]


async def test_f3_4_erasure_resumes_after_a_stop(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory
) -> None:
    """The server stops after any number of steps: the next retention round finishes, whatever was done."""
    for steps in range(4):
        family = await seed()
        await add_history(family, at=clock.wall(), events=5)
        await _close(db, clock, family)
        for _ in range(steps):
            async with SqlUnitOfWork(db.sessions, clock) as uow:
                await erase_step(uow, family.parent_id, clock.wall(), 2)
                await uow.commit()
        await _retention(db, clock)
        async with db.sessions() as session:
            assert (await session.get_one(Parent, family.parent_id)).pw_hash == ERASED
    assert (await _count(db, Child), await _count(db, UsageEvent)) == (0, 0)
    assert (await _actions(db)).count(DATA_ERASED) == 4


async def test_f3_4_erasure_failure_is_left_to_the_hourly_job(
    db: Database, clock: FixedClock, seed: Seed, monkeypatch: pytest.MonkeyPatch
) -> None:
    family = await seed()
    await _close(db, clock, family)

    async def broken(*_args: object) -> bool:
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr("ogk_server.application.account_deletion.erase_step", broken)
        assert await EraseAccount(SqlUnitOfWork(db.sessions, clock), clock)(family.parent_id) is False
    assert await _count(db, Child) == 1
    await _retention(db, clock)
    assert await _count(db, Child) == 0


async def test_f3_4_erasure_catches_a_child_created_while_closing(
    db: Database, clock: FixedClock, seed: Seed, add_sibling: AddSibling
) -> None:
    """A request already past its session check can still write after the scrub: the job finds it."""
    family = await seed()
    await _request(db, clock, family, confirm=True)
    late = await add_sibling(family)
    await _retention(db, clock)
    assert (await _count(db, Child), await _count(db, DeviceProfile)) == (0, 0)
    async with db.sessions() as session:
        assert late in set(await session.scalars(select(DeviceRemoval.child_id)))


async def test_f3_4_erasure_touches_only_a_marked_account(
    db: Database, clock: FixedClock, seed: Seed, add_history: AddHistory
) -> None:
    family = await seed()
    await add_history(family, at=clock.wall())
    before = await _dump(db)
    assert await EraseAccount(SqlUnitOfWork(db.sessions, clock), clock)(family.parent_id)
    async with SqlUnitOfWork(db.sessions, clock) as uow:
        system = Actor.system()
        assert await uow.parents.next_to_erase(system) is None
        assert not await uow.children.delete_of_marked(family.child_id, system)
        await uow.history.start_clear_of_marked(family.parent_id, clock.wall(), system)
        await uow.commit()
    assert await _dump(db) == before


async def test_f3_4_erasure_repo_is_system_only(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    for actor in (Actor.parent(family.parent_id), Actor.child_view(family.child_id)):
        async with SqlUnitOfWork(db.sessions, clock) as uow:
            for call in (
                uow.parents.get_email_hash(family.parent_id, actor),
                uow.parents.next_to_erase(actor),
                uow.parents.erase_marked(family.parent_id, "0" * 64, actor),
                uow.children.first_of_marked(family.parent_id, actor),
                uow.children.delete_of_marked(family.child_id, actor),
                uow.history.start_clear_of_marked(family.parent_id, clock.wall(), actor),
            ):
                with pytest.raises(NotFound):
                    await call
