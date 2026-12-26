"""The server expires unanswered child requests from its own startup; ``OGK_REQUEST_SWEEP_SEC=0`` turns that off.

Owner: SV-Server · Task: T-048
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import ChildRequest
from ogk_server.main import create_app
from ogk_server.settings import Settings
from pydantic import ValidationError

if TYPE_CHECKING:
    from conftest import Seed


async def _old_request(db: Database, seed: Seed, clock: FixedClock) -> uuid.UUID:
    family, eid = await seed(), uuid.uuid4()
    async with db.sessions() as session, session.begin():
        session.add(
            ChildRequest(
                eid=eid,
                child_id=family.child_id,
                device_id=family.device_id,
                kind="more_time",
                minutes=15,
                reason="homework",
                created_at=clock.wall() - timedelta(hours=1),
            )
        )
    return eid


async def _status(db: Database, eid: uuid.UUID) -> str:
    async with db.read_sessions() as session:
        return (await session.get_one(ChildRequest, eid)).status


async def test_nt3_server_expires_requests(settings: Settings, clock: FixedClock, db: Database, seed: Seed) -> None:
    eid = await _old_request(db, seed, clock)
    app = create_app(settings.model_copy(update={"request_sweep_sec": 1}), clock=clock)
    async with app.router.lifespan_context(app):
        async with asyncio.timeout(5):
            while await _status(db, eid) != "rejected":  # noqa: ASYNC110 - the job offers no event to wait on
                await asyncio.sleep(0.05)


async def test_nt3_request_expiry_can_be_turned_off(
    settings: Settings, clock: FixedClock, db: Database, seed: Seed
) -> None:
    eid = await _old_request(db, seed, clock)
    app = create_app(settings.model_copy(update={"request_sweep_sec": 0}), clock=clock)
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0.2)
    assert await _status(db, eid) == "pending"


@pytest.mark.parametrize("value", [-1, 3601])
def test_nt3_request_sweep_bounds(settings: Settings, value: int) -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate({**settings.model_dump(), "request_sweep_sec": value})
