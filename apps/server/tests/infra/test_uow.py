"""SqlUnitOfWork: one transaction per `async with`, commit or roll back, repos only inside it.

Owner: SV-Server · Task: T-011, T-012
"""

from __future__ import annotations

import asyncio
import uuid
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from fastapi import Depends, FastAPI
from ogk_server.application.ports import Actor, DeviceRecord, UnitOfWork
from ogk_server.auth.device_cache import DeviceStatusCache
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog
from ogk_server.infra.uow import SqlUnitOfWork, get_read_uow, get_uow
from sqlalchemy import event, func, select
from sqlalchemy.exc import OperationalError

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Seed


@pytest.fixture
def uow(db: Database, clock: FixedClock) -> SqlUnitOfWork:
    return SqlUnitOfWork(db.sessions, clock)


async def _audit_rows(db: Database) -> int:
    async with db.sessions() as session:
        return (await session.execute(select(func.count()).select_from(AuditLog))).scalar_one()


async def _write(uow: SqlUnitOfWork) -> None:
    await uow.audit.append(Actor.system(), None, "test_write", "test")


# --- Transaction -----------------------------------------------------------------------------


async def test_commit_keeps_the_writes(db: Database, uow: SqlUnitOfWork) -> None:
    async with uow:
        await _write(uow)
        await uow.commit()
    assert await _audit_rows(db) == 1


async def test_leaving_without_commit_rolls_back(db: Database, uow: SqlUnitOfWork) -> None:
    """A use case that forgets commit() — or returns early on an error path — writes nothing."""
    async with uow:
        await _write(uow)
    assert await _audit_rows(db) == 0


async def test_an_error_rolls_back_every_write_of_the_block(db: Database, uow: SqlUnitOfWork) -> None:
    """All or nothing: e.g. a device must never exist without its consent_recorded audit row."""
    with pytest.raises(ValueError, match="boom"):
        async with uow:
            await _write(uow)
            await _write(uow)
            raise ValueError("boom")
    assert await _audit_rows(db) == 0


# --- Lifecycle -------------------------------------------------------------------------------


async def test_repositories_work_inside_the_block(seed: Seed, uow: SqlUnitOfWork) -> None:
    family = await seed()
    async with uow:
        child = await uow.children.get_owned(family.child_id, Actor.parent(family.parent_id))
        device = await uow.devices.get_active(family.device_id)
    assert child.id == family.child_id
    assert device is not None and device.parent_id == family.parent_id


async def test_repositories_are_gone_after_the_block(uow: SqlUnitOfWork) -> None:
    """Using a repo after the transaction ended would silently run outside it: make it fail loudly."""
    async with uow:
        pass
    with pytest.raises(AttributeError):
        _ = uow.audit
    with pytest.raises(AttributeError):
        _ = uow.policies


async def test_every_repository_is_gone_after_the_block(uow: SqlUnitOfWork) -> None:
    """Review #140: each repository the class declares (``profiles``, ``removals`` included) is removed."""
    names = list(SqlUnitOfWork.__annotations__)
    assert {"profiles", "removals"} <= set(names)
    async with uow:
        pass
    for name in names:
        with pytest.raises(AttributeError):
            getattr(uow, name)


async def test_policies_are_reachable_inside_the_block(seed: Seed, uow: SqlUnitOfWork) -> None:
    """T-012: the heartbeat and GET /policy read the child's latest policy through the unit of work."""
    family = await seed()
    async with uow:
        assert await uow.policies.latest_version(family.child_id, Actor.child_view(family.child_id)) == 0


async def test_commit_outside_the_block_is_an_error(uow: SqlUnitOfWork) -> None:
    with pytest.raises(RuntimeError, match="async with"):
        await uow.commit()


async def test_unit_of_work_is_not_re_entrant(uow: SqlUnitOfWork) -> None:
    async with uow:
        with pytest.raises(RuntimeError, match="re-entrant"):
            async with uow:
                pass


async def test_unit_of_work_can_be_used_again_after_the_block(seed: Seed, uow: SqlUnitOfWork) -> None:
    """One request may run two blocks in turn (e.g. current_device, then the use case)."""
    family = await seed()
    for _ in range(2):
        async with uow:
            assert await uow.devices.get_active(family.device_id) is not None


async def test_get_uow_gives_each_request_its_own_unit_of_work(db: Database, clock: FixedClock) -> None:
    app = FastAPI()
    app.state.db, app.state.clock = db, clock
    seen: list[UnitOfWork] = []

    @app.get("/uow")
    async def handler(uow: UnitOfWork = Depends(get_uow)) -> None:  # noqa: B008 (FastAPI idiom)
        seen.append(uow)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        await client.get("/uow")
        await client.get("/uow")
    assert len(seen) == 2 and seen[0] is not seen[1]
    assert all(isinstance(uow, SqlUnitOfWork) for uow in seen)


async def test_a_read_only_unit_of_work_cannot_commit(db: Database, clock: FixedClock) -> None:
    """Read-only = no write lock taken, so it must never be the one that writes."""
    async with SqlUnitOfWork(db.read_sessions, clock, read_only=True) as uow:
        with pytest.raises(RuntimeError, match="read-only"):
            await uow.commit()


async def test_get_read_uow_is_read_only(db: Database, clock: FixedClock) -> None:
    app = FastAPI()
    app.state.db, app.state.clock = db, clock
    seen: list[SqlUnitOfWork] = []

    @app.get("/uow")
    async def handler(uow: SqlUnitOfWork = Depends(get_read_uow)) -> None:  # noqa: B008 (FastAPI idiom)
        seen.append(uow)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        await client.get("/uow")
    assert seen[0].read_only


# --- Device status cache (T-012) -------------------------------------------------------------


@pytest.fixture
def cache(clock: FixedClock) -> DeviceStatusCache:
    return DeviceStatusCache(clock)


async def _cached(cache: DeviceStatusCache, seed: Seed) -> DeviceRecord:
    """A seeded active device, already in the cache as if it had just authenticated."""
    family = await seed()
    device = DeviceRecord(id=family.device_id, parent_id=family.parent_id, status="active")
    cache.put(device, cache.epoch)
    return device


async def test_f4_6_committed_revoke_evicts_the_device(
    db: Database, clock: FixedClock, seed: Seed, cache: DeviceStatusCache
) -> None:
    """Refresh-token reuse revokes the device: its next request must not pass on a cached status."""
    device = await _cached(cache, seed)
    async with SqlUnitOfWork(db.sessions, clock, device_cache=cache) as uow:
        assert await uow.devices.revoke(device.id, Actor.system())
        assert cache.get(device.id) == device  # not yet: the revoke may still roll back
        await uow.commit()
    assert cache.get(device.id) is None


async def test_f4_6_committed_re_pairing_evicts_the_replaced_device(
    db: Database, clock: FixedClock, seed: Seed, cache: DeviceStatusCache
) -> None:
    family = await seed()
    async with SqlUnitOfWork(db.sessions, clock, device_cache=cache) as uow:
        old = await uow.devices.add(family.parent_id, family.child_id, "f" * 64, b"k" * 32)
        await uow.commit()
    cache.put(old, cache.epoch)
    async with SqlUnitOfWork(db.sessions, clock, device_cache=cache) as uow:
        assert await uow.devices.revoke_active_by_fingerprint("f" * 64) == old.id
        await uow.commit()
    assert cache.get(old.id) is None


async def test_f4_6_rolled_back_revoke_evicts_nothing(
    db: Database, clock: FixedClock, seed: Seed, cache: DeviceStatusCache
) -> None:
    """The device is still active in the table, so the cached status is still true."""
    device = await _cached(cache, seed)
    epoch = cache.epoch
    async with SqlUnitOfWork(db.sessions, clock, device_cache=cache) as uow:
        await uow.devices.revoke(device.id, Actor.system())
    assert cache.get(device.id) == device
    assert cache.epoch == epoch


async def test_f4_6_commit_without_a_revoke_leaves_the_cache_alone(
    db: Database, clock: FixedClock, seed: Seed, cache: DeviceStatusCache
) -> None:
    """Every heartbeat commits: that must not void lookups in flight (epoch unchanged)."""
    device = await _cached(cache, seed)
    epoch = cache.epoch
    async with SqlUnitOfWork(db.sessions, clock, device_cache=cache) as uow:
        assert not await uow.devices.revoke(uuid.uuid4(), Actor.system())  # nothing to revoke
        await _write(uow)
        await uow.commit()
    assert cache.get(device.id) == device
    assert cache.epoch == epoch


async def test_f4_6_a_revoke_is_evicted_once(
    db: Database, clock: FixedClock, seed: Seed, cache: DeviceStatusCache
) -> None:
    """A second commit in the same block must not evict the first commit's ids again."""
    device = await _cached(cache, seed)
    async with SqlUnitOfWork(db.sessions, clock, device_cache=cache) as uow:
        await uow.devices.revoke(device.id, Actor.system())
        await uow.commit()
        epoch = cache.epoch
        await _write(uow)
        await uow.commit()
    assert cache.epoch == epoch


async def test_f4_6_get_uow_evicts_from_the_app_cache(
    db: Database, clock: FixedClock, seed: Seed, cache: DeviceStatusCache
) -> None:
    device = await _cached(cache, seed)
    app = FastAPI()
    app.state.db, app.state.clock, app.state.device_cache = db, clock, cache

    @app.post("/revoke")
    async def handler(uow: UnitOfWork = Depends(get_uow)) -> None:  # noqa: B008 (FastAPI idiom)
        async with uow:
            await uow.devices.revoke(device.id, Actor.system())
            await uow.commit()

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/revoke")
    assert cache.get(device.id) is None


async def test_begin_takes_the_write_lock_before_any_statement(db: Database, clock: FixedClock) -> None:
    """T-085 review #145: a use case reads the clock after ``begin()``, once the lock is held."""

    @event.listens_for(db.engine.sync_engine, "connect")
    def _short_wait(connection: Any, _record: Any) -> None:  # the real 10 s would only make this test slow
        connection.execute("PRAGMA busy_timeout = 200")

    first, second = SqlUnitOfWork(db.sessions, clock), SqlUnitOfWork(db.sessions, clock)
    async with first:
        await first.begin()
        async with second:
            with pytest.raises(OperationalError, match="locked"):
                await asyncio.wait_for(second.begin(), timeout=10)  # waits the busy timeout, then gives up


async def test_begin_outside_the_block_is_an_error(uow: SqlUnitOfWork) -> None:
    with pytest.raises(RuntimeError, match="begin"):
        await uow.begin()
