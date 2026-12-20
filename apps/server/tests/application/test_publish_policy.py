"""PublishPolicy: a parent's edit becomes a new signed, audited policy version (F1.1, F1.2, NT4, NT5).

Runs the real use case on the real SQLite unit of work, with the real signer and a recording
nudger, so "policy and audit are written together or not at all" is tested for real.

Owner: SV-Server · Task: T-020
"""

from __future__ import annotations

import asyncio
import base64
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import pytest
import structlog
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import verify
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import PolicyBody, SignedEnvelope
from ogk_server.application.policy_changes import RuleLimitReached, RuleRejected
from ogk_server.application.policy_edit import PolicyEdit, default_policy_body, next_body
from ogk_server.application.ports import Actor, NotFound, PolicyRecord
from ogk_server.application.publish_policy import PolicyConflict, PublishPolicy, PublishResult
from ogk_server.infra.audit import SqlAuditRepo
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog, Policy
from ogk_server.infra.policy_signer import Ed25519PolicySigner
from ogk_server.infra.repositories import SqlPolicyRepo
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.settings import SigningKey
from sqlalchemy import func, select

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddPolicy, Family, Seed


KID = "srv-2026-12"
IP = "203.0.113.9"
OPEN = Schedule.all_open()
NIGHT = Schedule.night_lock()
OLD = PolicyEdit(60, 120, OPEN, OPEN)  # what v41 holds
NEW = PolicyEdit(90, 150, NIGHT, NIGHT)  # what the parent publishes


class RecordingNudger:
    """Remembers its calls and what the database held at that moment (nudge only after the commit)."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self.calls: list[tuple[uuid.UUID, int]] = []
        self.versions_stored_at_call: list[int] = []
        self.error: Exception | None = None

    async def policy_published(self, child_id: uuid.UUID, version: int) -> None:
        async with self._db.read_sessions() as session:
            stored = await session.scalar(select(func.max(Policy.version)).where(Policy.child_id == child_id))
        self.versions_stored_at_call.append(stored or 0)
        self.calls.append((child_id, version))
        if self.error is not None:
            raise self.error


@pytest.fixture
def private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def nudger(db: Database) -> RecordingNudger:
    return RecordingNudger(db)


@pytest.fixture
def publish(db: Database, clock: FixedClock, private_key: Ed25519PrivateKey, nudger: RecordingNudger) -> PublishPolicy:
    signer = Ed25519PolicySigner(SigningKey(KID, private_key))
    return PublishPolicy(SqlUnitOfWork(db.sessions, clock), signer, nudger, clock)


def _parent(family: Family, display: str | None = "Mẹ") -> Actor:
    return Actor.parent(family.parent_id, display=display)


async def _seed_v41(family: Family, add_policy: AddPolicy) -> dict[str, Any]:
    """The child's policy v41: 60/120 minutes, open grids, some rules T-020 must not touch."""
    base = default_policy_body(family.child_id)
    base.update(
        tz="Europe/Paris",
        budgets=[{"category": "games", "minutes": 45}],
        domains=[{"suffix": "games.example", "category": "games", "verdict": "limit"}],
        category_verdicts={"games": "limit", "uncategorized": "allow"},
        safesearch="moderate",
    )
    body = next_body(
        base,
        OLD,
        policy_id=uuid.uuid4(),
        version=41,
        issued_at=datetime(2026, 12, 8, 9, 0, tzinfo=UTC),
        display="Bố",
    )
    await add_policy(family.child_id, 41, body=body, signature=b"s" * 64, kid=KID)
    return body


async def _policies(db: Database, child_id: uuid.UUID) -> list[Policy]:
    async with db.sessions() as session:
        return list(await session.scalars(select(Policy).where(Policy.child_id == child_id).order_by(Policy.version)))


async def _audit(db: Database) -> list[AuditLog]:
    async with db.sessions() as session:
        return list(await session.scalars(select(AuditLog).order_by(AuditLog.seq)))


async def test_f1_1_publish_creates_the_next_version_from_the_latest_body(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy, clock: FixedClock
) -> None:
    family = await seed()
    v41 = await _seed_v41(family, add_policy)
    result = await publish(_parent(family), family.child_id, NEW, 41, IP)
    assert result == PublishResult(42, True)
    stored = (await _policies(db, family.child_id))[-1]
    body = stored.body
    assert stored.version == 42
    assert body["policy_id"] == str(stored.id) != v41["policy_id"]
    assert body["version"] == 42
    issued = clock.wall().replace(microsecond=0)
    assert body["issued_at"] == issued.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert body["expires_at"] == (issued + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert (stored.issued_at, stored.expires_at, stored.created_by) == (
        issued,
        issued + timedelta(days=7),
        family.parent_id,
    )
    assert body["quota_min"] == {"weekday": 90, "weekend": 150}
    assert body["schedule"] == {"weekday": NIGHT.to_b64(), "weekend": NIGHT.to_b64()}
    assert body["set_by"] == {"display": "Mẹ", "at": body["issued_at"]}
    untouched = ("schema_version", "child_id", "tz", "budgets", "apps", "domains", "category_verdicts", "safesearch")
    assert {k: body[k] for k in untouched} == {k: v41[k] for k in untouched}
    PolicyBody.model_validate(body, strict=True)
    assert body["child_id"] == str(family.child_id)


async def test_f1_1_published_policy_signed_with_policy_key(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy, private_key: Ed25519PrivateKey
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    await publish(_parent(family), family.child_id, NEW, 41, IP)
    stored = (await _policies(db, family.child_id))[-1]
    assert stored.kid == KID and len(stored.signature) == 64
    envelope = SignedEnvelope(body=stored.body, kid=stored.kid, sig=base64.b64encode(stored.signature).decode())
    assert verify({KID: private_key.public_key()}, envelope) == stored.body
    with pytest.raises(Exception, match="bad_signature"):  # the token key (any other key) must not verify it
        verify({KID: Ed25519PrivateKey.generate().public_key()}, envelope)


async def test_f1_1_publish_audits_quota_and_schedule(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    await publish(_parent(family), family.child_id, NEW, 41, IP)
    rows = await _audit(db)
    assert [row.action for row in rows] == ["policy.quota_updated", "policy.schedule_updated"]
    quota, schedule = rows
    assert quota.old_value == {"quota_weekday_min": 60, "quota_weekend_min": 120}
    assert quota.new_value == {"quota_weekday_min": 90, "quota_weekend_min": 150, "policy_version": 42}
    assert schedule.old_value == {"weekday_b64": OPEN.to_b64(), "weekend_b64": OPEN.to_b64()}
    assert schedule.new_value == {"weekday_b64": NIGHT.to_b64(), "weekend_b64": NIGHT.to_b64(), "policy_version": 42}
    for row in rows:
        assert (row.actor_id, row.actor_role, row.ip, row.target) == (
            family.parent_id,
            "parent",
            IP,
            f"child:{family.child_id}",
        )


async def test_f1_1_publish_audits_only_the_group_that_changed(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    await publish(_parent(family), family.child_id, PolicyEdit(90, 120, OPEN, OPEN), 41, IP)
    assert [row.action for row in await _audit(db)] == ["policy.quota_updated"]


async def test_f1_1_publish_same_settings_is_noop(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy, nudger: RecordingNudger
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    assert await publish(_parent(family), family.child_id, OLD, 41, IP) == PublishResult(41, False)
    assert [p.version for p in await _policies(db, family.child_id)] == [41]
    assert await _audit(db) == []
    assert nudger.calls == []


async def test_f1_2_publish_change_in_an_ignored_row_is_noop(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy, nudger: RecordingNudger
) -> None:
    """Saturday of the weekday grid is never read by the agent: no new version, no audit, no nudge."""
    family = await seed()
    await _seed_v41(family, add_policy)
    saturday_in_weekday_grid = OPEN.with_slot(5, 20, open_=False)
    edit = PolicyEdit(60, 120, saturday_in_weekday_grid, OPEN)
    assert await publish(_parent(family), family.child_id, edit, 41, IP) == PublishResult(41, False)
    assert [p.version for p in await _policies(db, family.child_id)] == [41]
    assert await _audit(db) == []
    assert nudger.calls == []


async def test_f1_1_publish_stale_base_version_is_409(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy, nudger: RecordingNudger
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    with pytest.raises(PolicyConflict) as conflict:
        await publish(_parent(family), family.child_id, NEW, 40, IP)
    assert conflict.value.current_version == 41
    assert conflict.value.code == "policy_conflict"
    assert [p.version for p in await _policies(db, family.child_id)] == [41]
    assert await _audit(db) == []
    assert nudger.calls == []


async def test_f1_1_retry_after_a_lost_200_is_a_noop_not_a_conflict(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy, nudger: RecordingNudger
) -> None:
    """The 200 of a save got lost; the page still says v41 and sends the same settings again (spec T-020 §2)."""
    family = await seed()
    await _seed_v41(family, add_policy)
    assert await publish(_parent(family), family.child_id, NEW, 41, IP) == PublishResult(42, True)
    assert await publish(_parent(family), family.child_id, NEW, 41, IP) == PublishResult(42, False)
    assert [p.version for p in await _policies(db, family.child_id)] == [41, 42]  # no v43
    assert len(await _audit(db)) == 2  # the first save's two rows only
    assert nudger.calls == [(family.child_id, 42)]  # nudged once, for the save that wrote


async def test_f1_1_stale_page_with_other_settings_is_still_a_conflict(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy
) -> None:
    """Only the very settings now in force are "already saved"; anything else must not overwrite the newer rules."""
    family = await seed()
    await _seed_v41(family, add_policy)
    await publish(_parent(family), family.child_id, NEW, 41, IP)  # v42 = NEW
    with pytest.raises(PolicyConflict) as conflict:
        await publish(_parent(family), family.child_id, OLD, 41, IP)  # a page that still shows v41's OLD
    assert conflict.value.current_version == 42
    assert [p.version for p in await _policies(db, family.child_id)] == [41, 42]


async def test_f1_1_base_version_ahead_of_the_server_is_a_conflict_even_if_unchanged(
    publish: PublishPolicy, seed: Seed, add_policy: AddPolicy
) -> None:
    """A page cannot know a version the server does not have: never a "saved", whatever it sends."""
    family = await seed()
    await _seed_v41(family, add_policy)
    with pytest.raises(PolicyConflict) as conflict:
        await publish(_parent(family), family.child_id, OLD, 42, IP)
    assert conflict.value.current_version == 41


async def test_f1_1_first_policy_is_built_from_the_default_body(
    publish: PublishPolicy, db: Database, seed: Seed
) -> None:
    family = await seed()
    assert await publish(_parent(family), family.child_id, NEW, 0, IP) == PublishResult(1, True)
    body = (await _policies(db, family.child_id))[0].body
    default = default_policy_body(family.child_id)
    for name in ("tz", "budgets", "apps", "domains", "category_verdicts", "safesearch", "child_id"):
        assert body[name] == default[name]
    assert body["version"] == 1 and body["quota_min"] == {"weekday": 90, "weekend": 150}
    rows = await _audit(db)
    assert [(row.action, row.old_value) for row in rows] == [
        ("policy.quota_updated", None),
        ("policy.schedule_updated", None),
    ]


async def test_f1_1_first_policy_with_other_base_version_is_409(publish: PublishPolicy, seed: Seed) -> None:
    family = await seed()
    with pytest.raises(PolicyConflict) as conflict:
        await publish(_parent(family), family.child_id, NEW, 1, IP)
    assert conflict.value.current_version == 0


async def test_f1_1_publish_unknown_child_is_404(publish: PublishPolicy, seed: Seed, nudger: RecordingNudger) -> None:
    family = await seed()
    with pytest.raises(NotFound):
        await publish(_parent(family), uuid.uuid4(), NEW, 0, IP)
    assert nudger.calls == []


async def test_f1_1_publish_other_parents_child_is_404(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy
) -> None:
    """Not yours looks exactly like not existing, even with a stale base_version (no version leak)."""
    family, stranger = await seed(), await seed()
    await _seed_v41(family, add_policy)
    with pytest.raises(NotFound):
        await publish(_parent(stranger), family.child_id, NEW, 41, IP)
    with pytest.raises(NotFound):
        await publish(_parent(stranger), family.child_id, NEW, 7, IP)  # not a 409: the version stays secret
    assert [p.version for p in await _policies(db, family.child_id)] == [41]
    assert await _audit(db) == []


async def test_f1_1_publish_requires_parent_actor(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    others = [
        Actor.child_view(family.child_id),
        Actor.system(),
    ]
    for actor in others:
        with pytest.raises(NotFound):
            await publish(actor, family.child_id, NEW, 41, IP)
    assert [p.version for p in await _policies(db, family.child_id)] == [41]


async def test_f1_1_publish_without_display_name_fails(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy, nudger: RecordingNudger
) -> None:
    """NT4: never an anonymous restriction. It is a programming error, so nothing is written."""
    family = await seed()
    await _seed_v41(family, add_policy)
    with pytest.raises(ValueError, match="display"):
        await publish(_parent(family, display=None), family.child_id, NEW, 41, IP)
    assert [p.version for p in await _policies(db, family.child_id)] == [41]
    assert nudger.calls == []


async def test_f4_2_nudge_runs_once_after_the_commit(
    publish: PublishPolicy, seed: Seed, add_policy: AddPolicy, nudger: RecordingNudger
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    await publish(_parent(family), family.child_id, NEW, 41, IP)
    assert nudger.calls == [(family.child_id, 42)]
    assert nudger.versions_stored_at_call == [42]  # the new policy was already visible to other readers


async def test_f4_2_nudge_failure_still_returns_the_result(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy, nudger: RecordingNudger
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    nudger.error = RuntimeError("hub is down")
    with structlog.testing.capture_logs() as logs:
        result = await publish(_parent(family), family.child_id, NEW, 41, IP)
    assert result == PublishResult(42, True)
    assert [p.version for p in await _policies(db, family.child_id)] == [41, 42]
    failed = [entry for entry in logs if entry["event"] == "policy_nudge_failed"]
    assert failed == [
        {"event": "policy_nudge_failed", "log_level": "warning", "child_id": str(family.child_id), "version": 42}
    ]


async def test_f1_1_publish_logs_ids_only(
    publish: PublishPolicy, seed: Seed, add_policy: AddPolicy, nudger: RecordingNudger
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    nudger.error = RuntimeError("hub is down")
    with structlog.testing.capture_logs() as logs:
        await publish(_parent(family, display="Mẹ Lan"), family.child_id, NEW, 41, IP)
    text = repr(logs)
    for secret in ("Mẹ Lan", NIGHT.to_b64(), "quota", IP):
        assert secret not in text


async def test_f1_1_publish_rolls_back_audit_and_policy_together(
    publish: PublishPolicy,
    db: Database,
    seed: Seed,
    add_policy: AddPolicy,
    nudger: RecordingNudger,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    original = SqlAuditRepo.append
    calls = 0

    async def failing_second_append(self: SqlAuditRepo, *args: Any, **kwargs: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("disk full")
        await original(self, *args, **kwargs)

    monkeypatch.setattr(SqlAuditRepo, "append", failing_second_append)
    with pytest.raises(RuntimeError, match="disk full"):
        await publish(_parent(family), family.child_id, NEW, 41, IP)
    assert [p.version for p in await _policies(db, family.child_id)] == [41]
    assert await _audit(db) == []
    assert nudger.calls == []


async def test_f1_1_concurrent_publishes_get_distinct_versions(
    db: Database,
    clock: FixedClock,
    private_key: Ed25519PrivateKey,
    nudger: RecordingNudger,
    seed: Seed,
    add_policy: AddPolicy,
) -> None:
    """Two tabs save at once from v41: one becomes v42, the other gets a conflict, never a second v42."""
    family = await seed()
    await _seed_v41(family, add_policy)

    def publisher() -> PublishPolicy:  # one unit of work per request, as in the app
        signer = Ed25519PolicySigner(SigningKey(KID, private_key))
        return PublishPolicy(SqlUnitOfWork(db.sessions, clock), signer, nudger, clock)

    results = await asyncio.gather(
        publisher()(_parent(family), family.child_id, NEW, 41, IP),
        publisher()(_parent(family), family.child_id, PolicyEdit(30, 30, OPEN, OPEN), 41, IP),
        return_exceptions=True,
    )
    assert sorted(type(r).__name__ for r in results) == ["PolicyConflict", "PublishResult"]
    assert [p.version for p in await _policies(db, family.child_id)] == [41, 42]


async def test_f1_1_publish_refuses_a_stored_body_of_another_child(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy, nudger: RecordingNudger
) -> None:
    """child_id in the body must be this child's (every policy would be wrong_child at the agent)."""
    family, other = await seed(), await seed()
    await add_policy(family.child_id, 1, body=default_policy_body(other.child_id))
    with pytest.raises(ValueError, match="another child"):
        await publish(_parent(family), family.child_id, NEW, 1, IP)
    assert [p.version for p in await _policies(db, family.child_id)] == [1]
    assert nudger.calls == []


@pytest.mark.parametrize("display", ["Nguyen Thi Private Name " * 3, "x" * 65, "   "], ids=["long", "65", "blank"])
async def test_f1_1_publish_long_display_name_is_handled(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy, nudger: RecordingNudger, display: str
) -> None:
    """A name the policy cannot hold (> 64, blank): a clean error, nothing written, no name in text or logs."""
    family = await seed()
    await _seed_v41(family, add_policy)
    with structlog.testing.capture_logs() as logs, pytest.raises(ValueError, match="display name") as error:
        await publish(_parent(family, display=display), family.child_id, NEW, 41, IP)
    assert "Private" not in str(error.value) and error.value.__context__ is None  # nothing chained that quotes it
    assert "Private" not in repr(logs)
    assert [p.version for p in await _policies(db, family.child_id)] == [41]
    assert nudger.calls == []


async def test_f1_1_publish_accepts_a_64_character_display_name(
    publish: PublishPolicy, seed: Seed, add_policy: AddPolicy
) -> None:
    """The limit is exactly the policy's (PolicySetBy.display, 64): not one character less."""
    family = await seed()
    await _seed_v41(family, add_policy)
    assert (await publish(_parent(family, display="x" * 64), family.child_id, NEW, 41, IP)).version == 42


async def test_f1_1_publish_hides_a_corrupt_stored_body_from_the_error(
    publish: PublishPolicy, db: Database, seed: Seed, add_policy: AddPolicy
) -> None:
    """If the stored body no longer validates, the error must not carry its fields (they end up in the log)."""
    family = await seed()
    body = default_policy_body(family.child_id) | {"tz": "Private/Zone;"}  # fails the tz pattern when carried over
    await add_policy(family.child_id, 1, body=body)
    with pytest.raises(ValueError, match="invalid policy body") as error:
        await publish(_parent(family), family.child_id, NEW, 1, IP)
    assert "Private" not in str(error.value) and error.value.__cause__ is None and error.value.__suppress_context__


async def test_f1_1_lost_race_without_the_write_lock_is_a_conflict_not_a_500(
    publish: PublishPolicy,
    db: Database,
    seed: Seed,
    add_policy: AddPolicy,
    nudger: RecordingNudger,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Databases without BEGIN IMMEDIATE (PostgreSQL): both writers read v41, the loser's INSERT of v42 fails.

    Simulated by serving a stale "latest" while v42 already exists; the answer must still be the 409.
    """
    family = await seed()
    v41 = await _seed_v41(family, add_policy)
    await add_policy(family.child_id, 42)
    stale = PolicyRecord(41, v41, b"s" * 64, KID)

    async def stale_latest(self: SqlPolicyRepo, child_id: uuid.UUID, actor: Actor) -> PolicyRecord:
        return stale

    monkeypatch.setattr(SqlPolicyRepo, "latest", stale_latest)
    with pytest.raises(PolicyConflict) as conflict:
        await publish(_parent(family), family.child_id, NEW, 41, IP)
    assert conflict.value.current_version == 42
    assert [p.version for p in await _policies(db, family.child_id)] == [41, 42]
    assert await _audit(db) == []
    assert nudger.calls == []


async def test_f4_2_slow_nudge_does_not_hold_the_answer(
    publish: PublishPolicy,
    db: Database,
    seed: Seed,
    add_policy: AddPolicy,
    nudger: RecordingNudger,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A WebSocket stuck on a half-open connection must not keep the parent waiting for a committed save."""
    family = await seed()
    await _seed_v41(family, add_policy)
    monkeypatch.setattr("ogk_server.application.publish_policy.NUDGE_TIMEOUT_SEC", 0.05)

    async def stuck(child_id: uuid.UUID, version: int) -> None:
        await asyncio.sleep(30)

    nudger.policy_published = stuck  # type: ignore[method-assign]
    with structlog.testing.capture_logs() as logs:
        result = await asyncio.wait_for(publish(_parent(family), family.child_id, NEW, 41, IP), timeout=5)
    assert result == PublishResult(42, True)
    assert [p.version for p in await _policies(db, family.child_id)] == [41, 42]
    assert [entry["event"] for entry in logs] == ["policy_nudge_failed"]


class _AddDomains:
    """A fake change: appends ``count`` domain rules (``.example`` only, CLAUDE.md rule 5)."""

    def __init__(self, count: int) -> None:
        self._count = count

    def apply(self, body: dict[str, Any]) -> dict[str, Any]:
        out = dict(body)
        out["domains"] = [
            *body["domains"],
            *({"suffix": f"d{i}.example", "category": "games", "verdict": "limit"} for i in range(self._count)),
        ]
        return out


class _Refuse:
    def apply(self, body: dict[str, Any]) -> dict[str, Any]:
        raise RuleRejected("nt6_protected")


async def test_f2_4_no_base_version_applies_on_the_latest_version(
    publish: PublishPolicy, seed: Seed, add_policy: AddPolicy, db: Database
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    result = await publish(_parent(family), family.child_id, _AddDomains(2), None, IP)
    assert result == PublishResult(42, True)
    assert len((await _policies(db, family.child_id))[-1].body["domains"]) == 3  # the seeded one + 2


async def test_f2_4_a_change_that_changes_nothing_is_not_published(
    publish: PublishPolicy, seed: Seed, add_policy: AddPolicy, db: Database
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    result = await publish(_parent(family), family.child_id, _AddDomains(0), None, IP)
    assert result == PublishResult(41, False)
    assert len(await _policies(db, family.child_id)) == 1


async def test_f2_3_a_rejected_change_writes_nothing_and_does_not_nudge(
    publish: PublishPolicy, seed: Seed, add_policy: AddPolicy, db: Database, nudger: RecordingNudger
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    with pytest.raises(RuleRejected) as raised:
        await publish(_parent(family), family.child_id, _Refuse(), None, IP)
    assert raised.value.code == "nt6_protected"
    assert len(await _policies(db, family.child_id)) == 1
    assert nudger.calls == []


async def test_f2_4_rule_limit_reached_writes_nothing(
    publish: PublishPolicy, seed: Seed, add_policy: AddPolicy, db: Database, nudger: RecordingNudger
) -> None:
    family = await seed()
    await _seed_v41(family, add_policy)
    with pytest.raises(RuleLimitReached) as raised:
        await publish(_parent(family), family.child_id, _AddDomains(20_000), None, IP)  # 20 001 > 20 000
    assert "example" not in str(raised.value)  # the text never carries rule input
    assert len(await _policies(db, family.child_id)) == 1
    assert nudger.calls == []
