"""``/readyz``'s checks: schema, writing, workers, and how often the write check runs (T-124 part A).

Owner: SV-Server · Task: T-124
"""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from ogk_server.infra import readiness
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.readiness import ReadinessProbe, check_sqlite_write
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
    monkeypatch.setattr(readiness, "check_sqlite_write", checks.append)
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
        patch.setattr(readiness, "check_sqlite_write", broken)
        assert not await probe.ready()
    assert logs == [{"event": "database_not_writable", "log_level": "error", "code": "PermissionError"}]
    clock.advance(timedelta(seconds=10))
    assert await probe.ready()


async def test_f6_the_write_check_changes_nothing(db: Database) -> None:
    path = Path(str(db.engine.url.database))
    before = await db.schema_revision()
    check_sqlite_write(path)
    assert await db.schema_revision() == before


def test_f6_the_write_check_never_creates_a_file(tmp_path: Path) -> None:
    with pytest.raises(readiness.sqlite3.OperationalError):
        check_sqlite_write(tmp_path / "missing.db")
    assert not (tmp_path / "missing.db").exists()
