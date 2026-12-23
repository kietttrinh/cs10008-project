"""The server applies retention from its own startup; ``OGK_RETENTION_SEC=0`` turns that off (T-046).

Owner: SV-Server · Task: T-046
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import UsageEvent
from ogk_server.main import create_app
from ogk_server.settings import Settings
from pydantic import ValidationError
from sqlalchemy import func, select

if TYPE_CHECKING:
    from conftest import AddHistory, Seed


async def _events(db: Database) -> int:
    async with db.read_sessions() as session:
        return int(await session.scalar(select(func.count()).select_from(UsageEvent)) or 0)


async def test_f3_4_retention_runs_at_startup(
    settings: Settings, clock: FixedClock, db: Database, seed: Seed, add_history: AddHistory
) -> None:
    await add_history(await seed(), at=clock.wall() - timedelta(days=91))
    app = create_app(settings, clock=clock)
    async with app.router.lifespan_context(app):
        async with asyncio.timeout(5):
            while await _events(db):  # noqa: ASYNC110 - the job offers no event to wait on
                await asyncio.sleep(0.02)


async def test_f3_4_retention_can_be_turned_off(
    settings: Settings, clock: FixedClock, db: Database, seed: Seed, add_history: AddHistory
) -> None:
    await add_history(await seed(), at=clock.wall() - timedelta(days=91))
    app = create_app(settings.model_copy(update={"retention_sec": 0}), clock=clock)
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0.3)
    assert await _events(db) == 1


def test_f3_4_retention_interval_is_bounded(settings: Settings) -> None:
    assert settings.retention_sec == 3600
    for bad in (-1, 86_401):
        with pytest.raises(ValidationError):
            Settings.model_validate({**settings.model_dump(), "retention_sec": bad})
