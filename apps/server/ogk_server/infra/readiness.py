"""What ``/readyz`` checks: the schema, that the database can be written, and that no worker has died (02 §9).

``/readyz`` is public, so its answer never says what is wrong: ``ready()`` returns a bool and the reason
goes to the log, each at most once per ``LOG_AGAIN_SEC`` (a flood of requests must not fill the log).

The database check (spec T-124 §3 A4) uses its own connection, never the pool: writers waiting for the lock
can hold every pooled connection. It reads the schema revision, then takes the write lock without waiting,
for one statement that changes nothing, and rolls back. ``BEGIN IMMEDIATE`` alone would pass on a read-only
file. The result is kept for ``CHECK_SEC`` behind one lock, so a flood of anonymous requests costs one check.
Limits: nothing reaches the disk, so a full disk is found by the workers' ``error_class``; and a live task
does not prove that its rounds succeed.

Owner: SV-Server · Task: T-124
"""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path

import structlog
from ogk_core.domain.clock import Clock

from ogk_server.infra.db import SCHEMA_REVISION, Database

CHECK_SEC = 10.0
LOG_AGAIN_SEC = 60.0
_READ_WAIT_SEC = 0.5
_BUSY = frozenset({sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED})

log = structlog.get_logger(__name__)

Problem = tuple[str, str]  # (log event, fixed code)


class NotWritable(Exception):
    """The schema could be read, but a write failed."""


def check_sqlite(path: Path) -> str | None:
    """The schema revision. ``NotWritable`` if a write fails; a lock held by another writer is fine."""
    uri = path.absolute().as_uri() + "?mode=rw"  # never creates a missing file
    with closing(sqlite3.connect(uri, uri=True, timeout=_READ_WAIT_SEC, isolation_level=None)) as connection:
        row = connection.execute("SELECT version_num FROM alembic_version").fetchone()
        connection.execute("PRAGMA busy_timeout = 0")
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("UPDATE alembic_version SET version_num = version_num")
            connection.execute("ROLLBACK")
        except sqlite3.Error as exc:
            if exc.sqlite_errorcode & 0xFF not in _BUSY:  # the low byte is the primary code
                raise NotWritable(type(exc).__name__) from exc
    return None if row is None else str(row[0])


class ReadinessProbe:
    def __init__(self, database: Database, clock: Clock, workers: Mapping[str, asyncio.Task[None]]) -> None:
        self._database = database
        self._clock = clock
        self._workers = workers
        self._lock = asyncio.Lock()
        self._checked_at: float | None = None
        self._database_problem: Problem | None = None
        self._logged_at: dict[Problem, float] = {}

    async def ready(self) -> bool:
        problem = self._stopped_worker() or await self._cached_database_problem()
        if problem is not None:
            self._report(problem)
        return problem is None

    def _report(self, problem: Problem) -> None:
        now = self._clock.monotonic()
        last = self._logged_at.get(problem)
        if last is None or now - last >= LOG_AGAIN_SEC:
            self._logged_at[problem] = now
            event, code = problem
            log.error(event, code=code)

    def _stopped_worker(self) -> Problem | None:
        """A worker's loop only ends at shutdown: one that is done while the server runs has died."""
        return next((("worker_stopped", name) for name, task in self._workers.items() if task.done()), None)

    async def _cached_database_problem(self) -> Problem | None:
        async with self._lock:
            now = self._clock.monotonic()
            if self._checked_at is None or now - self._checked_at >= CHECK_SEC:
                self._database_problem = await self._check_database()
                self._checked_at = now
            return self._database_problem

    async def _check_database(self) -> Problem | None:
        try:
            revision = await self._revision()
        except NotWritable as exc:
            return "database_not_writable", str(exc)
        except Exception as exc:  # any database failure, no alembic_version table included
            return "database_not_readable", type(exc).__name__
        # another revision: `alembic upgrade head` not run, or the code is older than the database
        return None if revision == SCHEMA_REVISION else ("schema_mismatch", SCHEMA_REVISION)

    async def _revision(self) -> str | None:
        """Only SQLite files get the write check (the server's database, 02 §2)."""
        url = self._database.engine.url
        if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
            return await self._database.schema_revision()
        return await asyncio.to_thread(check_sqlite, Path(url.database))
