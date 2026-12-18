"""``RenewPolicies`` and its worker: a policy about to run out is republished with the same rules (F4.7).

Owner: SV-Server · Task: T-020
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import verify
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import PolicyBody, SignedEnvelope
from ogk_server.application.policy_edit import PolicyEdit, default_policy_body, next_body
from ogk_server.application.ports import Actor, ChildRecord, NotFound, RenewablePolicy
from ogk_server.application.renew_policies import BATCH, RENEW_WINDOW, RenewalReport, RenewPolicies
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Policy
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from ogk_server.workers.policy_renewal import PolicyRenewalWorker
from sqlalchemy import func, select

if TYPE_CHECKING:
    from conftest import AddPolicy, Family, Seed

KID = "srv-2026-12"
ISSUED = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)  # v41 ends at 2026-12-15 09:00
EDIT = PolicyEdit(60, 120, Schedule.night_lock(), Schedule.night_lock())


class RecordingNudger:
    def __init__(self, db: Database) -> None:
        self._db = db
        self.calls: list[tuple[uuid.UUID, int]] = []
        self.stored_at_call: list[int] = []

    async def policy_published(self, child_id: uuid.UUID, version: int) -> None:
        async with self._db.read_sessions() as session:
            self.stored_at_call.append(
                await session.scalar(select(func.max(Policy.version)).where(Policy.child_id == child_id)) or 0
            )
        self.calls.append((child_id, version))


@pytest.fixture
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def nudger(db: Database) -> RecordingNudger:
    return RecordingNudger(db)


@pytest.fixture
def renew(db: Database, clock: FixedClock, private_key: Ed25519PrivateKey, nudger: RecordingNudger) -> RenewPolicies:
    signer = Ed25519PolicySigner(SigningKey(KID, private_key))
    return RenewPolicies(SqlUnitOfWork(db.sessions, clock), signer, nudger, clock)


async def _seed_v41(family: Family, add_policy: AddPolicy) -> dict[str, Any]:
    """v41: rules the renewal must carry over unchanged, set by the parent on 2026-12-08."""
    base = default_policy_body(family.child_id)
    base.update(tz="Europe/Paris", budgets=[{"category": "games", "minutes": 45}], safesearch="moderate")
    body = next_body(base, EDIT, policy_id=uuid.uuid4(), version=41, issued_at=ISSUED, display="Bố")
    await add_policy(family.child_id, 41, body=body, signature=b"s" * 64, kid=KID)
    return body


async def _policies(db: Database, child_id: uuid.UUID) -> list[Policy]:
    async with db.sessions() as session:
        return list(await session.scalars(select(Policy).where(Policy.child_id == child_id).order_by(Policy.version)))


def _at(clock: FixedClock, when: datetime) -> None:
    clock.advance(when - clock.wall())


async def test_f4_7_renews_a_policy_that_ends_within_the_window(
    renew: RenewPolicies, db: Database, seed: Seed, add_policy: AddPolicy, clock: FixedClock, nudger: RecordingNudger
) -> None:
    family = await seed()
    v41 = await _seed_v41(family, add_policy)
    _at(clock, ISSUED + timedelta(days=5))  # two days left
    assert await renew() == RenewalReport(renewed=1, skipped=0, failed=0, more=False)
    old, new = await _policies(db, family.child_id)
    assert old.version == 41 and new.version == 42
    assert new.body["version"] == 42 and new.body["policy_id"] == str(new.id) != v41["policy_id"]
    issued = clock.wall().replace(microsecond=0)
    assert (new.issued_at, new.expires_at) == (issued, issued + timedelta(days=7))
    assert new.body["issued_at"] == issued.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert new.body["expires_at"] == (issued + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert nudger.calls == [(family.child_id, 42)]
    assert nudger.stored_at_call == [42]  # nudged only after the commit


async def test_f4_7_renewal_changes_no_rule_and_no_author(
    renew: RenewPolicies, db: Database, seed: Seed, add_policy: AddPolicy, clock: FixedClock
) -> None:
    family = await seed()
    v41 = await _seed_v41(family, add_policy)
    _at(clock, ISSUED + timedelta(days=6))
    await renew()
    old, new = await _policies(db, family.child_id)
    changed = {key for key in v41 if v41[key] != new.body[key]}
    assert changed == {"policy_id", "version", "issued_at", "expires_at"}  # set_by (who, when) stays the parent's
    assert new.body["set_by"] == {"display": "Bố", "at": "2026-12-08T09:00:00Z"}
    assert new.created_by == old.created_by
    PolicyBody.model_validate(new.body, strict=True)


async def test_f4_7_renewal_writes_no_audit_row(
    renew: RenewPolicies, db: Database, seed: Seed, add_policy: AddPolicy, clock: FixedClock
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    _at(clock, ISSUED + timedelta(days=6))
    await renew()
    async with db.sessions() as session:
        assert list(await session.scalars(select(AuditLog))) == []  # the rules did not change


async def test_f4_7_renewed_policy_verifies_with_the_policy_key(
    renew: RenewPolicies,
    db: Database,
    seed: Seed,
    add_policy: AddPolicy,
    clock: FixedClock,
    private_key: Ed25519PrivateKey,
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    _at(clock, ISSUED + timedelta(days=6))
    await renew()
    new = (await _policies(db, family.child_id))[-1]
    envelope = SignedEnvelope(body=new.body, kid=new.kid, sig=base64.b64encode(new.signature).decode())
    assert verify({KID: private_key.public_key()}, envelope) == new.body


async def test_f4_7_a_policy_with_enough_time_left_is_left_alone(
    renew: RenewPolicies, db: Database, seed: Seed, add_policy: AddPolicy, clock: FixedClock, nudger: RecordingNudger
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    _at(clock, ISSUED + timedelta(days=7) - RENEW_WINDOW - timedelta(minutes=1))  # just over three days left
    assert await renew() == RenewalReport(0, 0, 0, False)
    assert len(await _policies(db, family.child_id)) == 1
    assert nudger.calls == []


async def test_f4_7_an_already_expired_policy_is_renewed_too(
    renew: RenewPolicies, db: Database, seed: Seed, add_policy: AddPolicy, clock: FixedClock
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    _at(clock, ISSUED + timedelta(days=30))  # the job was down for weeks
    assert (await renew()).renewed == 1
    assert [p.version for p in await _policies(db, family.child_id)] == [41, 42]


async def test_f4_7_only_the_latest_version_counts(
    renew: RenewPolicies, db: Database, seed: Seed, add_policy: AddPolicy, clock: FixedClock
) -> None:
    family = await seed()
    await add_policy(family.child_id, 40)  # old and expired, but replaced
    await _seed_v41(family, add_policy)
    _at(clock, ISSUED + timedelta(days=1))  # v41 is fresh
    assert (await renew()).renewed == 0
    assert [p.version for p in await _policies(db, family.child_id)] == [40, 41]


async def test_f4_7_second_round_has_nothing_to_do(
    renew: RenewPolicies, db: Database, seed: Seed, add_policy: AddPolicy, clock: FixedClock
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    _at(clock, ISSUED + timedelta(days=6))
    assert (await renew()).renewed == 1
    assert (await renew()).renewed == 0  # v42 now lasts a week
    assert [p.version for p in await _policies(db, family.child_id)] == [41, 42]


async def test_f4_7_a_parent_who_saved_first_wins(
    renew: RenewPolicies, db: Database, seed: Seed, add_policy: AddPolicy, clock: FixedClock, nudger: RecordingNudger
) -> None:
    family = await seed()
    v41 = await _seed_v41(family, add_policy)
    _at(clock, ISSUED + timedelta(days=6))
    stale = RenewablePolicy(
        ChildRecord(family.child_id, family.parent_id), 41, v41, uuid.uuid4()
    )  # read before the parent saved
    await add_policy(family.child_id, 42)  # the parent's own v42
    assert await renew._renew(stale) is False
    assert [p.version for p in await _policies(db, family.child_id)] == [41, 42]
    assert nudger.calls == []


async def test_f4_7_one_broken_child_does_not_stop_the_others(
    renew: RenewPolicies, db: Database, seed: Seed, add_policy: AddPolicy, clock: FixedClock
) -> None:
    broken, healthy = await seed(), await seed()
    await add_policy(broken.child_id, 41)  # placeholder body {"version": 41}: not a valid PolicyBody
    await _seed_v41(healthy, add_policy)
    _at(clock, ISSUED + timedelta(days=6))
    report = await renew()
    assert (report.renewed, report.failed) == (1, 1)
    assert [p.version for p in await _policies(db, healthy.child_id)] == [41, 42]
    assert [p.version for p in await _policies(db, broken.child_id)] == [41]


async def test_f4_7_children_that_keep_failing_do_not_spin_the_batch(
    renew: RenewPolicies,
    db: Database,
    seed: Seed,
    add_policy: AddPolicy,
    clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("ogk_server.application.renew_policies.BATCH", 2)
    for _ in range(2):
        await add_policy((await seed()).child_id, 41)  # both broken: no progress is possible
    _at(clock, ISSUED + timedelta(days=6))
    assert (await renew()).more is False


async def test_f4_7_a_full_batch_asks_for_another_round(
    renew: RenewPolicies,
    db: Database,
    seed: Seed,
    add_policy: AddPolicy,
    clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("ogk_server.application.renew_policies.BATCH", 2)
    families = [await seed() for _ in range(3)]
    for family in families:
        await _seed_v41(family, add_policy)
    _at(clock, ISSUED + timedelta(days=6))
    first = await renew()
    assert (first.renewed, first.more) == (2, True)
    second = await renew()
    assert (second.renewed, second.more) == (1, False)


async def test_f4_7_only_the_system_actor_may_list_expiring_policies(
    db: Database, clock: FixedClock, seed: Seed
) -> None:
    family = await seed()
    for actor in (Actor.parent(family.parent_id), Actor.child_view(family.child_id), Actor.admin(family.parent_id)):
        async with SqlUnitOfWork(db.sessions, clock) as uow:
            with pytest.raises(NotFound):
                await uow.policies.expiring(clock.wall() + timedelta(days=99), actor, BATCH)


# --- the worker -------------------------------------------------------------------------------


class _Stop(BaseException):
    """Ends the worker's endless loop in a test, like a cancellation."""


async def test_f4_7_worker_runs_at_once_then_sleeps_between_rounds() -> None:
    calls: list[str] = []

    async def renew() -> RenewalReport:
        calls.append("renew")
        return RenewalReport(0, 0, 0, False)

    async def sleep(seconds: float) -> None:
        calls.append(f"sleep {seconds:g}")
        if calls.count("renew") == 2:
            raise _Stop

    with pytest.raises(_Stop):
        await PolicyRenewalWorker(renew, 3600, sleep).run()
    assert calls == ["renew", "sleep 3600", "renew", "sleep 3600"]


async def test_f4_7_worker_survives_a_failing_round() -> None:
    rounds = 0

    async def renew() -> RenewalReport:
        nonlocal rounds
        rounds += 1
        if rounds == 1:
            raise RuntimeError("database is locked")
        return RenewalReport(1, 0, 0, False)

    async def sleep(seconds: float) -> None:
        if rounds == 2:
            raise _Stop

    with pytest.raises(_Stop):
        await PolicyRenewalWorker(renew, 60, sleep).run()
    assert rounds == 2


async def test_f4_7_worker_goes_on_without_sleeping_after_a_full_batch() -> None:
    reports = [RenewalReport(BATCH, 0, 0, True), RenewalReport(1, 0, 0, False)]
    slept: list[float] = []

    async def renew() -> RenewalReport:
        return reports.pop(0)

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        raise _Stop

    with pytest.raises(_Stop):
        await PolicyRenewalWorker(renew, 3600, sleep).run()
    assert reports == [] and slept == [3600]  # slept once, after the short batch


async def test_f4_7_worker_stops_when_cancelled() -> None:
    async def renew() -> RenewalReport:
        return RenewalReport(0, 0, 0, False)

    task = asyncio.create_task(PolicyRenewalWorker(renew, 3600).run())
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
