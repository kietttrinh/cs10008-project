"""SqlUnitOfWork: one session per `async with`, repositories only inside it, not re-entrant.

Commit/rollback of writes is tested with the first writing repository (audit, T-011 step 6).

Owner: SV-Server · Task: T-011
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx
import pytest
from fastapi import Depends, FastAPI
from ogk_server.application.ports import Actor, UnitOfWork
from ogk_server.infra.db import Database
from ogk_server.infra.uow import SqlUnitOfWork, get_uow

if TYPE_CHECKING:  # conftest is not importable at runtime under --import-mode=importlib
    from conftest import Seed


async def test_repositories_work_inside_the_block(db: Database, seed: Seed) -> None:
    family = await seed()
    async with SqlUnitOfWork(db.sessions) as uow:
        child = await uow.children.get_owned(family.child_id, Actor.parent(family.parent_id))
        device = await uow.devices.get_active(family.device_id)
    assert child.id == family.child_id
    assert device is not None and device.child_id == family.child_id


async def test_repositories_are_gone_after_the_block(db: Database) -> None:
    """Using a repo after the transaction ended would silently run outside it: make it fail loudly."""
    uow = SqlUnitOfWork(db.sessions)
    async with uow:
        pass
    with pytest.raises(AttributeError):
        _ = uow.devices


async def test_commit_outside_the_block_is_an_error(db: Database) -> None:
    with pytest.raises(RuntimeError, match="async with"):
        await SqlUnitOfWork(db.sessions).commit()


async def test_unit_of_work_is_not_re_entrant(db: Database) -> None:
    uow = SqlUnitOfWork(db.sessions)
    async with uow:
        with pytest.raises(RuntimeError, match="re-entrant"):
            async with uow:
                pass


async def test_unit_of_work_can_be_used_again_after_the_block(db: Database, seed: Seed) -> None:
    """One request may run two blocks in turn (e.g. current_device, then the use case)."""
    family = await seed()
    uow = SqlUnitOfWork(db.sessions)
    for _ in range(2):
        async with uow:
            assert await uow.devices.get_active(family.device_id) is not None


async def test_errors_inside_the_block_propagate(db: Database) -> None:
    with pytest.raises(ValueError, match="boom"):
        async with SqlUnitOfWork(db.sessions):
            raise ValueError("boom")


async def test_get_uow_gives_each_request_its_own_unit_of_work(db: Database) -> None:
    app = FastAPI()
    app.state.db = db
    seen: list[UnitOfWork] = []

    @app.get("/uow")
    async def handler(uow: UnitOfWork = Depends(get_uow)) -> None:  # noqa: B008 (FastAPI idiom)
        seen.append(uow)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        await client.get("/uow")
        await client.get("/uow")
    assert len(seen) == 2 and seen[0] is not seen[1]
    assert all(isinstance(uow, SqlUnitOfWork) for uow in seen)
