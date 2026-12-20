"""The server renews expiring policies from its own startup, and ``OGK_POLICY_RENEWAL_SEC=0`` turns that off.

Owner: SV-Server · Task: T-020
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_core.domain.schedule import Schedule
from ogk_server.application.policy_edit import PolicyEdit, default_policy_body, next_body
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import Policy
from ogk_server.main import create_app
from ogk_server.settings import Settings
from pydantic import ValidationError
from sqlalchemy import select

if TYPE_CHECKING:
    from conftest import AddPolicy, Seed

ISSUED = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)


async def _versions(db: Database, child_id: uuid.UUID) -> list[int]:
    async with db.read_sessions() as session:
        return list(
            await session.scalars(select(Policy.version).where(Policy.child_id == child_id).order_by(Policy.version))
        )


async def _expiring_family(seed: Seed, add_policy: AddPolicy, clock: FixedClock) -> uuid.UUID:
    family = await seed()
    edit = PolicyEdit(60, 120, Schedule.all_open(), Schedule.all_open())
    body = next_body(
        default_policy_body(family.child_id), edit, policy_id=uuid.uuid4(), version=41, issued_at=ISSUED, display="Bố"
    )
    await add_policy(family.child_id, 41, body=body, signature=b"s" * 64, kid="srv-2026-11")
    clock.advance(ISSUED + timedelta(days=6) - clock.wall())  # one day left
    return family.child_id


async def test_f4_7_server_renews_at_startup(
    settings: Settings, clock: FixedClock, db: Database, seed: Seed, add_policy: AddPolicy
) -> None:
    child_id = await _expiring_family(seed, add_policy, clock)
    app = create_app(settings, clock=clock)
    async with app.router.lifespan_context(app):
        async with asyncio.timeout(5):
            while await _versions(db, child_id) != [41, 42]:  # noqa: ASYNC110 - the job offers no event to wait on
                await asyncio.sleep(0.02)


async def test_f4_7_renewal_can_be_turned_off(
    settings: Settings, clock: FixedClock, db: Database, seed: Seed, add_policy: AddPolicy
) -> None:
    child_id = await _expiring_family(seed, add_policy, clock)
    app = create_app(settings.model_copy(update={"policy_renewal_sec": 0}), clock=clock)
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0.3)
    assert await _versions(db, child_id) == [41]


def test_f4_7_renewal_interval_is_bounded(settings: Settings) -> None:
    for bad in (-1, 86_401):
        with pytest.raises(ValidationError):
            Settings.model_validate({**settings.model_dump(), "policy_renewal_sec": bad})
