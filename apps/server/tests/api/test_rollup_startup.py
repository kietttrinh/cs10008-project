"""The server folds events into ``daily_rollup`` from its own startup; ``OGK_ROLLUP_SEC=0`` turns that off.

Owner: SV-Server · Task: T-041
"""

from __future__ import annotations

import asyncio
import uuid
from typing import TYPE_CHECKING

import pytest
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import DailyRollup, UsageEvent
from ogk_server.main import create_app
from ogk_server.settings import Settings
from ogk_server.workers import rollup as rollup_worker
from pydantic import ValidationError
from sqlalchemy import func, select

if TYPE_CHECKING:
    from conftest import Seed


async def _seed_event(db: Database, seed: Seed, clock: FixedClock) -> None:
    family = await seed()
    async with db.sessions() as session, session.begin():
        session.add(
            UsageEvent(
                eid=uuid.uuid4(),
                ts=clock.wall(),
                device_id=family.device_id,
                child_id=family.child_id,
                type="app_stop",
                subject="a.exe",
                duration_sec=60,
                policy_id=uuid.uuid4(),
            )
        )


async def _rollup_rows(db: Database) -> int:
    async with db.read_sessions() as session:
        return await session.scalar(select(func.count()).select_from(DailyRollup)) or 0


async def test_f3_2_server_rolls_up_at_startup(
    settings: Settings, clock: FixedClock, db: Database, seed: Seed, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rollup_worker, "STARTUP_DELAY_SEC", 0.0)  # the real 45 s wait is pinned in test_rollup_worker
    await _seed_event(db, seed, clock)
    app = create_app(settings, clock=clock)
    async with app.router.lifespan_context(app):
        async with asyncio.timeout(5):
            while await _rollup_rows(db) != 1:  # noqa: ASYNC110 - the job offers no event to wait on
                await asyncio.sleep(0.02)


async def test_f3_2_rollup_can_be_turned_off(settings: Settings, clock: FixedClock, db: Database, seed: Seed) -> None:
    await _seed_event(db, seed, clock)
    app = create_app(settings.model_copy(update={"rollup_sec": 0}), clock=clock)
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0.3)
    assert await _rollup_rows(db) == 0


def test_f3_2_rollup_interval_is_bounded(settings: Settings) -> None:
    assert settings.rollup_sec == 300
    for bad in (-1, 3_601):
        with pytest.raises(ValidationError):
            Settings.model_validate({**settings.model_dump(), "rollup_sec": bad})
