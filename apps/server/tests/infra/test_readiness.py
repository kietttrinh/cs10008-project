"""``/readyz``'s checks: schema, writing, workers, and how often the write check runs (T-124 part A).

Owner: SV-Server · Task: T-124
"""

from __future__ import annotations

import asyncio
import itertools
import os
import time
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from ogk_server.infra import readiness
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import SCHEMA_REVISION, Database
from ogk_server.infra.readiness import ReadinessProbe, check_sqlite
from sqlalchemy import text
from structlog.testing import capture_logs

if TYPE_CHECKING:
    from conftest import HoldWriteLock


@pytest.fixture
async def worker() -> AsyncIterator[asyncio.Task[None]]:
    task = asyncio.create_task(asyncio.Event().wait())  # a loop that never ends
    yield task  # type: ignore[misc]
    task.cancel()


@pytest.fixture
def probe(db: Database, clock: FixedClock, worker: asyncio.Task[None]) -> ReadinessProbe:
    return ReadinessProbe(db, clock, {"rollup": worker})


async def test_f6_ready_when_all_is_well(probe: ReadinessProbe) -> None:
    with capture_logs() as logs:
        assert await probe.ready()
    assert logs == []


async def test_f6_ready_without_any_worker(db: Database, clock: FixedClock) -> None:
    """Workers switched off by their settings are not in the map."""
    assert await ReadinessProbe(db, clock, {}).ready()


async def test_f6_a_stopped_worker_is_reported_once(probe: ReadinessProbe, worker: asyncio.Task[None]) -> None:
    worker.cancel()
    await asyncio.wait({worker})
    with capture_logs() as logs:
        assert [await probe.ready() for _ in range(3)] == [False] * 3
    assert logs == [{"event": "worker_stopped", "log_level": "error", "code": "rollup"}]


async def test_f6_a_held_write_lock_is_still_ready(probe: ReadinessProbe, hold_write_lock: HoldWriteLock) -> None:
    async with hold_write_lock():
        started = time.monotonic()
        assert await probe.ready()
        assert time.monotonic() - started < 1.0


@pytest.mark.skipif(os.name == "nt" or getattr(os, "geteuid", lambda: 1)() == 0, reason="needs POSIX file modes")
async def test_f6_a_read_only_file_is_not_ready(probe: ReadinessProbe, db: Database) -> None:
    path = str(db.engine.url.database)
    os.chmod(path, 0o444)
    try:
        with capture_logs() as logs:
            assert not await probe.ready()
    finally:
        os.chmod(path, 0o644)
    assert logs == [{"event": "database_not_writable", "log_level": "error", "code": "OperationalError"}]


async def test_f6_readyz_checks_writing_once_per_window(
    probe: ReadinessProbe, clock: FixedClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    checks: list[Path] = []

    def check(path: Path) -> str:
        checks.append(path)
        return SCHEMA_REVISION

    monkeypatch.setattr(readiness, "check_sqlite", check)
    assert all(await asyncio.gather(*(probe.ready() for _ in range(100))))
    assert len(checks) == 1
    clock.advance(timedelta(seconds=9.9))
    await probe.ready()
    assert len(checks) == 1
    clock.advance(timedelta(seconds=0.1))
    await probe.ready()
    assert len(checks) == 2


async def test_f6_ready_again_after_the_cause_is_gone(
    probe: ReadinessProbe, clock: FixedClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_: Path) -> None:
        raise PermissionError("/var/lib/ogk/ogk.db")

    with monkeypatch.context() as patch, capture_logs() as logs:
        patch.setattr(readiness, "check_sqlite", broken)
        assert not await probe.ready()
    assert logs == [{"event": "database_not_readable", "log_level": "error", "code": "PermissionError"}]
    clock.advance(timedelta(seconds=10))
    assert await probe.ready()


async def test_f6_the_write_check_changes_nothing(db: Database) -> None:
    path = Path(str(db.engine.url.database))
    before = await db.schema_revision()
    assert check_sqlite(path) == before
    assert await db.schema_revision() == before


def test_f6_the_write_check_never_creates_a_file(tmp_path: Path) -> None:
    with pytest.raises(readiness.sqlite3.OperationalError):
        check_sqlite(tmp_path / "missing.db")
    assert not (tmp_path / "missing.db").exists()


async def test_f6_ready_is_quick_while_writers_queue_for_the_lock(
    probe: ReadinessProbe, db: Database, hold_write_lock: HoldWriteLock
) -> None:
    """The waiting writers hold every pooled connection; the probe needs none of them (sec-review L2)."""

    async def write() -> None:
        async with db.sessions() as session:
            await session.execute(text("SELECT 1"))  # BEGIN IMMEDIATE: waits for the lock

    async with hold_write_lock():
        writers = [asyncio.create_task(write()) for _ in range(15)]
        await asyncio.sleep(0.2)
        started = time.monotonic()
        assert await probe.ready()
        assert time.monotonic() - started < 1.0
    await asyncio.gather(*writers)


async def test_f6_a_flapping_reason_is_logged_once_a_minute(
    probe: ReadinessProbe, clock: FixedClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Good and bad answers in turn must not write one line each (sec-review L1)."""
    answers = itertools.cycle(["older", SCHEMA_REVISION])
    monkeypatch.setattr(readiness, "check_sqlite", lambda _: next(answers))
    monkeypatch.setattr(readiness, "CHECK_SEC", 0.0)
    line = {"event": "schema_mismatch", "log_level": "error", "code": SCHEMA_REVISION}
    with capture_logs() as logs:
        assert [await probe.ready() for _ in range(100)] == [False, True] * 50
        assert logs == [line]
        clock.advance(timedelta(seconds=60))
        assert not await probe.ready()
    assert logs == [line] * 2
