"""Actor-scoped repositories: who may read which child (04 §5.5) and device authentication.

Owner: SV-Server · Task: T-011, T-012
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.ports import (
    Actor,
    ChildRecord,
    DeviceHealth,
    DeviceRecord,
    EnrollCodeRecord,
    NotFound,
    RefreshTokenRecord,
)
from ogk_server.infra.db import Database
from ogk_server.infra.models import Device, DeviceProfile, DeviceRemoval
from ogk_server.infra.repositories import (
    SqlChildRepo,
    SqlDeviceRepo,
    SqlEnrollCodeRepo,
    SqlProfileRepo,
    SqlRefreshTokenRepo,
)
from sqlalchemy import delete, func, select, update

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import AddSibling, Family, Seed

# --- ChildRepo.get_owned ---------------------------------------------------------------------


async def _get_child(db: Database, child_id: uuid.UUID, actor: Actor) -> ChildRecord:
    async with db.sessions() as session:
        return await SqlChildRepo(session).get_owned(child_id, actor)


async def test_parent_gets_their_own_child(db: Database, seed: Seed) -> None:
    family = await seed()
    child = await _get_child(db, family.child_id, Actor.parent(family.parent_id))
    assert child == ChildRecord(id=family.child_id, parent_id=family.parent_id)


async def test_another_parent_gets_not_found(db: Database, seed: Seed) -> None:
    """404, not 403: another parent must not even learn that this child id exists."""
    family, other = await seed(), await seed()
    with pytest.raises(NotFound):
        await _get_child(db, family.child_id, Actor.parent(other.parent_id))


async def test_f4_4_names_of_is_scoped_like_get_owned(db: Database, seed: Seed) -> None:
    """ChildRepo.names_of (T-047): the owner and the child's own view read the names; nobody else does."""
    family, other = await seed(), await seed()
    async with db.sessions() as session:
        repo = SqlChildRepo(session)
        for actor in (Actor.parent(family.parent_id), Actor.child_view(family.child_id)):
            names = await repo.names_of(family.child_id, actor)
            assert (names.child_id, names.parent_id) == (family.child_id, family.parent_id)
        for stranger in (Actor.parent(other.parent_id), Actor.child_view(other.child_id), Actor.system()):
            with pytest.raises(NotFound):
                await repo.names_of(family.child_id, stranger)
        with pytest.raises(NotFound):
            await repo.names_of(uuid.uuid4(), Actor.parent(family.parent_id))


async def test_child_view_gets_only_its_own_child(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    assert (await _get_child(db, family.child_id, Actor.child_view(family.child_id))).id == family.child_id
    with pytest.raises(NotFound):
        await _get_child(db, other.child_id, Actor.child_view(family.child_id))


async def test_system_actor_gets_no_child(db: Database, seed: Seed) -> None:
    """Only the roles listed in 04 §5.5 may read a child; anything else is refused."""
    family = await seed()
    with pytest.raises(NotFound):
        await _get_child(db, family.child_id, Actor.system())


async def test_unknown_child_is_not_found(db: Database, seed: Seed) -> None:
    family = await seed()
    with pytest.raises(NotFound):
        await _get_child(db, uuid.uuid4(), Actor.parent(family.parent_id))


# --- DeviceRepo.get_active -------------------------------------------------------------------


async def _get_device(db: Database, device_id: uuid.UUID) -> DeviceRecord | None:
    async with db.sessions() as session:
        return await SqlDeviceRepo(session).get_active(device_id)


async def test_active_device_is_found(db: Database, seed: Seed) -> None:
    family: Family = await seed()
    assert await _get_device(db, family.device_id) == DeviceRecord(
        id=family.device_id, parent_id=family.parent_id, status="active"
    )


async def test_revoked_or_unknown_device_is_none(db: Database, seed: Seed) -> None:
    revoked = await seed(device_status="revoked")
    assert await _get_device(db, revoked.device_id) is None
    assert await _get_device(db, uuid.uuid4()) is None


# --- DeviceRepo.revoke -----------------------------------------------------------------------


async def _revoke(db: Database, device_id: uuid.UUID, actor: Actor) -> bool:
    async with db.sessions() as session, session.begin():
        return await SqlDeviceRepo(session).revoke(device_id, actor)


async def test_system_revokes_an_active_device_once(db: Database, seed: Seed) -> None:
    """True only for the call that changed the state, so callers audit the event exactly once."""
    family = await seed()
    assert await _revoke(db, family.device_id, Actor.system()) is True
    assert await _get_device(db, family.device_id) is None
    assert await _revoke(db, family.device_id, Actor.system()) is False


async def test_parent_revokes_only_their_own_device(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    assert await _revoke(db, family.device_id, Actor.parent(other.parent_id)) is False
    assert await _get_device(db, family.device_id) is not None  # untouched
    assert await _revoke(db, family.device_id, Actor.parent(family.parent_id)) is True


async def test_child_view_cannot_revoke_a_device(db: Database, seed: Seed) -> None:
    family = await seed()
    with pytest.raises(NotFound):
        await _revoke(db, family.device_id, Actor.child_view(family.child_id))
    assert await _get_device(db, family.device_id) is not None


# --- DeviceRepo.record_heartbeat (T-012) -----------------------------------------------------

SEEN = datetime(2026, 12, 8, 9, 15, 2, tzinfo=UTC)
HEALTH = DeviceHealth(agent_version="1.0", flags=frozenset({"tray_unavailable", "clock_tamper"}))


async def _heartbeat(
    db: Database, device_id: uuid.UUID, seen_at: datetime, health: DeviceHealth
) -> DeviceHealth | None:
    async with db.sessions() as session, session.begin():
        return await SqlDeviceRepo(session).record_heartbeat(device_id, seen_at, health)


async def _stored(db: Database, device_id: uuid.UUID) -> Device:
    async with db.sessions() as session:
        device = await session.get(Device, device_id)
        assert device is not None
        return device


async def test_f4_6_first_heartbeat_has_no_previous_snapshot(db: Database, seed: Seed) -> None:
    family = await seed()
    assert await _heartbeat(db, family.device_id, SEEN, HEALTH) is None
    device = await _stored(db, family.device_id)
    assert (device.last_seen, device.agent_version) == (SEEN, "1.0")
    assert device.last_flags == ["clock_tamper", "tray_unavailable"]  # sorted: stable JSON, easy to compare


async def test_f4_6_heartbeat_returns_the_previous_snapshot_and_overwrites_it(db: Database, seed: Seed) -> None:
    """The use case compares old and new flags to audit a newly raised clock_tamper once (spec §8 Q2/Q3)."""
    family = await seed()
    await _heartbeat(db, family.device_id, SEEN, HEALTH)
    later = DeviceHealth(agent_version="1.1", flags=frozenset())
    previous = await _heartbeat(db, family.device_id, SEEN + timedelta(minutes=1), later)
    assert previous == DeviceHealth(HEALTH.agent_version, HEALTH.flags, last_seen=SEEN)  # T-094: the old time too
    device = await _stored(db, family.device_id)
    assert (device.last_seen, device.agent_version, device.last_flags) == (SEEN + timedelta(minutes=1), "1.1", [])


async def test_f4_6_heartbeat_of_a_revoked_or_unknown_device_writes_nothing(db: Database, seed: Seed) -> None:
    """Revoked between authentication and the write (re-pairing, token reuse): refuse, do not touch it."""
    revoked = await seed(device_status="revoked")
    with pytest.raises(NotFound):
        await _heartbeat(db, revoked.device_id, SEEN, HEALTH)
    device = await _stored(db, revoked.device_id)
    assert (device.last_seen, device.agent_version, device.last_flags) == (None, None, None)
    with pytest.raises(NotFound):
        await _heartbeat(db, uuid.uuid4(), SEEN, HEALTH)


# --- RefreshTokenRepo ------------------------------------------------------------------------

EXPIRES = datetime(2026, 12, 29, 9, 15, 2, tzinfo=UTC)


async def _add_token(db: Database, device_id: uuid.UUID, family_id: uuid.UUID, token_hash: str) -> None:
    async with db.sessions() as session, session.begin():
        await SqlRefreshTokenRepo(session).add(token_hash, device_id, family_id, EXPIRES)


async def _token(db: Database, token_hash: str) -> RefreshTokenRecord | None:
    async with db.sessions() as session:
        return await SqlRefreshTokenRepo(session).get(token_hash)


async def test_refresh_token_is_found_by_its_hash(db: Database, seed: Seed) -> None:
    family, family_id = await seed(), uuid.uuid4()
    await _add_token(db, family.device_id, family_id, "a" * 64)
    assert await _token(db, "a" * 64) == RefreshTokenRecord(
        token_hash="a" * 64, device_id=family.device_id, family_id=family_id, expires_at=EXPIRES, used=False
    )
    assert await _token(db, "b" * 64) is None


async def test_mark_used_succeeds_exactly_once(db: Database, seed: Seed) -> None:
    """The conditional UPDATE is the single-use guarantee: only one caller ever gets True."""
    family = await seed()
    await _add_token(db, family.device_id, uuid.uuid4(), "a" * 64)
    async with db.sessions() as session, session.begin():
        repo = SqlRefreshTokenRepo(session)
        assert await repo.mark_used("a" * 64) is True
        assert await repo.mark_used("a" * 64) is False
        assert await repo.mark_used("b" * 64) is False  # unknown
    token = await _token(db, "a" * 64)
    assert token is not None and token.used


async def test_revoke_family_kills_every_token_of_that_family_only(db: Database, seed: Seed) -> None:
    family, stolen, other = await seed(), uuid.uuid4(), uuid.uuid4()
    await _add_token(db, family.device_id, stolen, "a" * 64)
    await _add_token(db, family.device_id, stolen, "b" * 64)
    await _add_token(db, family.device_id, other, "c" * 64)
    async with db.sessions() as session, session.begin():
        await SqlRefreshTokenRepo(session).revoke_family(stolen)
    used = {h: (await _token(db, h)).used for h in ("a" * 64, "b" * 64, "c" * 64)}  # type: ignore[union-attr]
    assert used == {"a" * 64: True, "b" * 64: True, "c" * 64: False}


async def test_refresh_token_expiry_is_kept_in_utc(db: Database, seed: Seed) -> None:
    family = await seed()
    await _add_token(db, family.device_id, uuid.uuid4(), "a" * 64)
    token = await _token(db, "a" * 64)
    assert token is not None and token.expires_at.utcoffset() == timedelta(0)


async def test_purge_expired_deletes_only_expired_tokens_up_to_the_limit(db: Database, seed: Seed) -> None:
    """PRIVACY.md keeps refresh-token hashes 30 days: a token past ``expires_at`` is deleted, in batches."""
    family, family_id = await seed(), uuid.uuid4()
    async with db.sessions() as session, session.begin():
        repo = SqlRefreshTokenRepo(session)
        for i in range(5):
            await repo.add(f"{i}" * 64, family.device_id, family_id, EXPIRES - timedelta(days=1))  # expired
        await repo.add("f" * 64, family.device_id, family_id, EXPIRES + timedelta(seconds=1))  # still valid
    async with db.sessions() as session, session.begin():
        assert await SqlRefreshTokenRepo(session).purge_expired(EXPIRES, limit=3) == 3
    async with db.sessions() as session, session.begin():
        assert await SqlRefreshTokenRepo(session).purge_expired(EXPIRES, limit=3) == 2
    remaining = [h for h in ["f" * 64, *(f"{i}" * 64 for i in range(5))] if await _token(db, h) is not None]
    assert remaining == ["f" * 64]


async def test_purge_expired_keeps_a_used_token_until_it_expires(db: Database, seed: Seed) -> None:
    """A used, unexpired token must stay: presenting it again is how reuse (S7) is detected."""
    family = await seed()
    await _add_token(db, family.device_id, uuid.uuid4(), "a" * 64)
    async with db.sessions() as session, session.begin():
        repo = SqlRefreshTokenRepo(session)
        await repo.mark_used("a" * 64)
        assert await repo.purge_expired(EXPIRES - timedelta(seconds=1), limit=100) == 0
    assert await _token(db, "a" * 64) is not None


# --- DeviceRepo.add / revoke_active_by_fingerprint -------------------------------------------


async def test_add_device_creates_an_active_device(db: Database, seed: Seed) -> None:
    family = await seed()
    async with db.sessions() as session, session.begin():
        device = await SqlDeviceRepo(session).add(family.parent_id, family.child_id, "e" * 64, b"p" * 32)
    assert device.parent_id == family.parent_id and device.status == "active"
    assert await _bound(db, device.id) == (family.child_id,)  # the first binding (T-094)
    async with db.sessions() as session:
        row = await session.get_one(Device, device.id)
    assert (row.fingerprint_hash, row.agent_pubkey) == ("e" * 64, b"p" * 32)


async def test_revoke_by_fingerprint_frees_the_machine_for_a_new_pairing(db: Database, seed: Seed) -> None:
    """Reinstall: at most one active device per machine (partial unique index), so the old one goes."""
    family = await seed()
    async with db.sessions() as session:
        fingerprint = (await session.get_one(Device, family.device_id)).fingerprint_hash
    async with db.sessions() as session, session.begin():
        repo = SqlDeviceRepo(session)
        assert await repo.revoke_active_by_fingerprint(fingerprint) == family.device_id
        assert await repo.revoke_active_by_fingerprint(fingerprint) is None  # nothing active any more
        await repo.add(family.parent_id, family.child_id, fingerprint, b"p" * 32)  # no unique-index conflict now
    assert await _get_device(db, family.device_id) is None


# --- EnrollCodeRepo --------------------------------------------------------------------------

CREATED = datetime(2026, 11, 29, 9, 15, 2, tzinfo=UTC)


async def _add_code(db: Database, child_id: uuid.UUID, code_hash: str = "c" * 64) -> None:
    async with db.sessions() as session, session.begin():
        await SqlEnrollCodeRepo(session).add(code_hash, child_id, CREATED, CREATED + timedelta(minutes=10))


async def _code(db: Database, code_hash: str = "c" * 64) -> EnrollCodeRecord | None:
    async with db.sessions() as session:
        return await SqlEnrollCodeRepo(session).get(code_hash)


async def test_enroll_code_is_found_by_its_hash_with_the_childs_parent(db: Database, seed: Seed) -> None:
    """The parent id comes with the code: consent is recorded for them without a child lookup."""
    family = await seed()
    await _add_code(db, family.child_id)
    assert await _code(db) == EnrollCodeRecord(
        code_hash="c" * 64,
        child_id=family.child_id,
        parent_id=family.parent_id,
        expires_at=CREATED + timedelta(minutes=10),
        used_at=None,
    )
    assert await _code(db, "d" * 64) is None


async def test_enroll_code_mark_used_succeeds_exactly_once(db: Database, seed: Seed) -> None:
    family = await seed()
    await _add_code(db, family.child_id)
    used_at = CREATED + timedelta(minutes=3)
    async with db.sessions() as session, session.begin():
        repo = SqlEnrollCodeRepo(session)
        assert await repo.mark_used("c" * 64, used_at) is True
        assert await repo.mark_used("c" * 64, used_at) is False
    code = await _code(db)
    assert code is not None and code.used_at == used_at


# --- ProfileRepo and the revoke clean-up (T-094) ---------------------------------------------


async def _bound(db: Database, device_id: uuid.UUID) -> tuple[uuid.UUID, ...]:
    async with db.sessions() as session:
        return await SqlProfileRepo(session).bound_children(device_id)


async def test_f4_1_bound_children_are_ordered_and_active_only(
    db: Database, seed: Seed, add_sibling: AddSibling
) -> None:
    family = await seed()
    sibling = await add_sibling(family)
    assert await _bound(db, family.device_id) == tuple(sorted((family.child_id, sibling)))
    async with db.sessions() as session, session.begin():
        await session.execute(update(Device).where(Device.id == family.device_id).values(status="revoked"))
    assert await _bound(db, family.device_id) == ()  # a revoked device serves nobody, rows or not


async def test_f4_1_unbind_checks_ownership_in_the_statement(db: Database, seed: Seed) -> None:
    family, other = await seed(), await seed()
    async with db.sessions() as session, session.begin():
        repo = SqlProfileRepo(session)
        assert await repo.unbind(family.device_id, family.child_id, Actor.parent(other.parent_id)) is False
        assert await repo.unbind(family.device_id, other.child_id, Actor.parent(family.parent_id)) is False
        with pytest.raises(NotFound):
            await repo.unbind(family.device_id, family.child_id, Actor.child_view(family.child_id))
        assert await repo.unbind(family.device_id, family.child_id, Actor.parent(family.parent_id)) is True
        assert await repo.unbind(family.device_id, family.child_id, Actor.parent(family.parent_id)) is False
    assert await _bound(db, family.device_id) == ()


async def test_f4_1_bind_only_within_the_family(db: Database, seed: Seed) -> None:
    """The INSERT itself carries the same-family rule: another family's child or PC matches no row (T-110)."""
    family, other, gone = await seed(), await seed(), await seed(device_status="revoked")
    now = datetime(2026, 12, 26, 8, 0, tzinfo=UTC)
    async with db.sessions() as session, session.begin():
        repo = SqlProfileRepo(session)
        assert await repo.bind(family.device_id, other.child_id, now) is False
        assert await repo.bind(gone.device_id, gone.child_id, now) is False  # a revoked PC serves nobody
        assert await repo.unbind(family.device_id, family.child_id, Actor.parent(family.parent_id)) is True
        assert await repo.bind(family.device_id, family.child_id, now) is True
        assert await repo.bound_children(family.device_id) == (family.child_id,)
        row = await session.get(DeviceProfile, (family.device_id, family.child_id))
        assert row is not None and (row.created_at, row.last_policy_version) == (now, None)


async def test_f5_system_may_unbind_for_account_deletion(db: Database, seed: Seed) -> None:
    """T-046 phase 1 unbinds every PC of a marked account as the system actor."""
    family = await seed()
    async with db.sessions() as session, session.begin():
        assert await SqlProfileRepo(session).unbind(family.device_id, family.child_id, Actor.system()) is True
    assert await _bound(db, family.device_id) == ()


async def test_f4_1_record_versions_ignores_unbound_children(db: Database, seed: Seed) -> None:
    family = await seed()
    async with db.sessions() as session, session.begin():
        await SqlProfileRepo(session).record_versions(family.device_id, {family.child_id: 5, uuid.uuid4(): 9})
    async with db.sessions() as session:
        rows = (await session.execute(select(DeviceProfile.child_id, DeviceProfile.last_policy_version))).all()
    assert [tuple(r) for r in rows] == [(family.child_id, 5)]


async def test_f4_1_revoke_deletes_bindings_and_removals(db: Database, seed: Seed) -> None:
    """A status change does not cascade: every revoke path drops the join rows itself."""
    family, again = await seed(), await seed()
    async with db.sessions() as session, session.begin():
        session.add(DeviceRemoval(device_id=family.device_id, child_id=uuid.uuid4(), created_at=SEEN))
        session.add(DeviceRemoval(device_id=again.device_id, child_id=uuid.uuid4(), created_at=SEEN))
    assert await _revoke(db, family.device_id, Actor.system()) is True
    async with db.sessions() as session, session.begin():
        fingerprint = (await session.get_one(Device, again.device_id)).fingerprint_hash
        assert await SqlDeviceRepo(session).revoke_active_by_fingerprint(fingerprint) == again.device_id
    async with db.sessions() as session:
        for table in (DeviceProfile, DeviceRemoval):
            assert (await session.scalar(select(func.count()).select_from(table))) == 0, table.__tablename__


async def test_f4_1_lock_active_device(db: Database, seed: Seed) -> None:
    """Review #140: the ``done`` ack and the idle sweep lock the PC's row before deciding to revoke it."""
    family, revoked = await seed(), await seed(device_status="revoked")
    async with db.sessions() as session, session.begin():
        repo = SqlDeviceRepo(session)
        assert await repo.lock_active(family.device_id) is True
        assert await repo.lock_active(revoked.device_id) is False
        assert await repo.lock_active(uuid.uuid4()) is False


def test_f4_1_device_lock_is_for_update_on_postgresql() -> None:
    from ogk_server.infra.repositories import _lock_device_stmt
    from sqlalchemy.dialects import postgresql

    assert "FOR UPDATE" in str(_lock_device_stmt(uuid.uuid4()).compile(dialect=postgresql.dialect()))


async def test_f3_4_lock_child_for_history(db: Database, seed: Seed) -> None:
    """Security review M1 (T-046): the clear and the rollup write serialise on the child row (PostgreSQL)."""
    family, other = await seed(), await seed()
    async with db.sessions() as session, session.begin():
        repo = SqlChildRepo(session)
        assert await repo.lock(family.child_id, Actor.parent(family.parent_id)) is True
        assert await repo.lock(family.child_id, Actor.parent(other.parent_id)) is False
        assert await repo.lock(family.child_id, Actor.system()) is True
        assert await repo.lock(uuid.uuid4(), Actor.system()) is False
        with pytest.raises(NotFound):
            await repo.lock(family.child_id, Actor.child_view(family.child_id))


def test_f3_4_child_lock_is_no_key_update_on_postgresql() -> None:
    """Review #150: ``FOR NO KEY UPDATE`` still serialises a clear with a rollup, but not with the FK check.

    An upload holds its device row, then inserts ``usage_event``, whose FK takes ``FOR KEY SHARE`` on the
    child. ``FOR UPDATE`` would conflict with that while the clear, holding the child, waits for the device.
    """
    from ogk_server.infra.repositories import _lock_child_stmt
    from sqlalchemy.dialects import postgresql

    assert "FOR NO KEY UPDATE" in str(_lock_child_stmt(uuid.uuid4()).compile(dialect=postgresql.dialect()))


async def test_f3_4_family_reads_take_an_actor(db: Database, seed: Seed) -> None:
    """Security review L3 (anti-IDOR): T-046's family-wide reads are scoped by the caller."""
    family, other = await seed(), await seed()
    async with db.sessions() as session, session.begin():
        profiles, codes = SqlProfileRepo(session), SqlEnrollCodeRepo(session)
        assert await profiles.devices_of(family.child_id, Actor.parent(family.parent_id)) == (family.device_id,)
        assert await profiles.devices_of(family.child_id, Actor.parent(other.parent_id)) == ()
        assert await profiles.devices_of(family.child_id, Actor.system()) == (family.device_id,)
        bindings = await profiles.bindings_of_parent(family.parent_id, Actor.system())
        assert bindings == [(family.device_id, family.child_id)]
        assert await codes.delete_unused_of_parent(family.parent_id, Actor.system()) == 0
        for actor in (Actor.parent(family.parent_id), Actor.child_view(family.child_id)):
            with pytest.raises(NotFound):
                await profiles.bindings_of_parent(family.parent_id, actor)
            with pytest.raises(NotFound):
                await codes.delete_unused_of_parent(family.parent_id, actor)
        with pytest.raises(NotFound):
            await profiles.devices_of(family.child_id, Actor.child_view(family.child_id))


async def test_f4_1_is_idle_rechecks_one_device(db: Database, seed: Seed) -> None:
    """After the lock the sweep asks again: a heartbeat or a binding since the first read keeps the PC."""
    family = await seed()
    async with db.sessions() as session, session.begin():
        await session.execute(delete(DeviceProfile).where(DeviceProfile.device_id == family.device_id))
        session.add(DeviceRemoval(device_id=family.device_id, child_id=family.child_id, created_at=SEEN))
    cutoff = SEEN + timedelta(days=1)
    async with db.sessions() as session:
        assert await SqlDeviceRepo(session).is_idle(family.device_id, cutoff) is True
    async with db.sessions() as session, session.begin():
        await session.execute(
            update(Device).where(Device.id == family.device_id).values(last_seen=cutoff + timedelta(1))
        )
    async with db.sessions() as session:
        assert await SqlDeviceRepo(session).is_idle(family.device_id, cutoff) is False
