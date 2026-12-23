"""The server revokes silent idle PCs from its own startup; ``OGK_IDLE_SWEEP_SEC=0`` turns that off (T-094 D4).

Owner: SV-Server · Task: T-094
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import Device, DeviceProfile, DeviceRemoval
from ogk_server.main import create_app
from ogk_server.settings import Settings
from pydantic import ValidationError
from sqlalchemy import delete, select

if TYPE_CHECKING:
    from conftest import Seed


async def _silent_idle_device(db: Database, seed: Seed, clock: FixedClock) -> uuid.UUID:
    family = await seed()
    async with db.sessions() as session, session.begin():
        await session.execute(delete(DeviceProfile).where(DeviceProfile.device_id == family.device_id))
        session.add(DeviceRemoval(device_id=family.device_id, child_id=family.child_id, created_at=clock.wall()))
        (await session.get_one(Device, family.device_id)).last_seen = clock.wall()
    clock.advance(timedelta(days=31))
    return family.device_id


async def _status(db: Database, device_id: uuid.UUID) -> str:
    async with db.read_sessions() as session:
        return str(await session.scalar(select(Device.status).where(Device.id == device_id)))


async def test_f4_1_idle_sweep_runs_at_startup(settings: Settings, clock: FixedClock, db: Database, seed: Seed) -> None:
    device_id = await _silent_idle_device(db, seed, clock)
    app = create_app(settings, clock=clock)
    async with app.router.lifespan_context(app):
        async with asyncio.timeout(5):
            while await _status(db, device_id) != "revoked":  # noqa: ASYNC110 - the job offers no event to wait on
                await asyncio.sleep(0.02)


async def test_f4_1_idle_sweep_can_be_turned_off(
    settings: Settings, clock: FixedClock, db: Database, seed: Seed
) -> None:
    device_id = await _silent_idle_device(db, seed, clock)
    app = create_app(settings.model_copy(update={"idle_sweep_sec": 0}), clock=clock)
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0.3)
    assert await _status(db, device_id) == "active"


def test_f4_1_idle_sweep_interval_is_bounded(settings: Settings) -> None:
    for bad in (-1, 86_401):
        with pytest.raises(ValidationError):
            Settings.model_validate({**settings.model_dump(), "idle_sweep_sec": bad})
