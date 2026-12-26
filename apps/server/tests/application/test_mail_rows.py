"""``SweepMailRows`` and ``MailRowSweeper``: signup and reset rows live 24 hours (spec T-085 §0 D5).

The quotas count rows of the last 24 hours, so a row is deleted only once it is older than that;
a live or recent row stays.

Owner: SV-Server · Task: T-085
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from ogk_server.application.mail_rows import KEEP_FOR, SweepMailRows
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.models import PasswordReset, SignupRequest
from ogk_server.infra.uow import SqlUnitOfWork
from ogk_server.workers.mail_rows import MailRowSweeper
from sqlalchemy import func, select
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from conftest import Seed


async def _add_rows(db: Database, clock: FixedClock, parent_id: uuid.UUID, tag: str) -> None:
    now = clock.wall()
    async with SqlUnitOfWork(db.sessions, clock) as u:
        await u.signup_requests.add(uuid.uuid4(), "e" * 64, "enc", "vi", tag * 64, now, now + timedelta(minutes=15))
        await u.password_resets.add(parent_id, tag * 64, now, now + timedelta(minutes=5))
        await u.commit()


async def _count(db: Database) -> tuple[int, int]:
    async with db.sessions() as s:
        signups = await s.scalar(select(func.count()).select_from(SignupRequest))
        resets = await s.scalar(select(func.count()).select_from(PasswordReset))
    return int(signups or 0), int(resets or 0)


async def test_f5_mail_rows_older_than_24h_are_deleted(db: Database, clock: FixedClock, seed: Seed) -> None:
    family = await seed()
    await _add_rows(db, clock, family.parent_id, "a")  # will be 24 h + 1 s old
    clock.advance(timedelta(seconds=2))
    await _add_rows(db, clock, family.parent_id, "b")  # will be 24 h - 1 s old
    clock.advance(KEEP_FOR - timedelta(seconds=1))
    assert KEEP_FOR == timedelta(hours=24)
    deleted = await SweepMailRows(SqlUnitOfWork(db.sessions, clock), clock)()
    assert deleted == 2
    assert await _count(db) == (1, 1)


async def test_f5_mail_rows_sweep_with_nothing_old_deletes_nothing(db: Database, clock: FixedClock) -> None:
    assert await SweepMailRows(SqlUnitOfWork(db.sessions, clock), clock)() == 0


async def test_f5_mail_row_sweeper_runs_hourly_and_survives_a_failure() -> None:
    rounds = 0
    slept: list[float] = []

    async def sweep() -> int:
        nonlocal rounds
        rounds += 1
        if rounds == 1:
            raise RuntimeError("database is locked")
        return 0

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        if len(slept) == 2:
            raise asyncio.CancelledError

    with capture_logs() as logs, pytest.raises(asyncio.CancelledError):
        await MailRowSweeper(sweep, 3600, sleep).run()
    assert (rounds, slept) == (2, [3600, 3600])
    assert [e["event"] for e in logs] == ["mail_rows_round_failed"]
