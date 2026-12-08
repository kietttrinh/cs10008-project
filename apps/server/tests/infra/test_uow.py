"""SqlUnitOfWork: one transaction per `async with`, commit or roll back, repos only inside it.

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx
import pytest
from fastapi import Depends, FastAPI
from ogk_server.application.ports import Actor, UnitOfWork
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import AuditLog
from ogk_server.infra.uow import SqlUnitOfWork, get_read_uow, get_uow
from sqlalchemy import func, select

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
    assert device is not None and device.child_id == family.child_id


async def test_repositories_are_gone_after_the_block(uow: SqlUnitOfWork) -> None:
    """Using a repo after the transaction ended would silently run outside it: make it fail loudly."""
    async with uow:
        pass
    with pytest.raises(AttributeError):
        _ = uow.audit
    with pytest.raises(AttributeError):
        _ = uow.policies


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
