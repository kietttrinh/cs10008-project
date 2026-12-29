"""What ``/readyz`` checks: the schema, that the database can be written, and that no worker has died (02 §9).

``/readyz`` is public, so its answer never says what is wrong: ``ready()`` returns a bool and the reason
goes to the log, once per change of reason (a monitor asking every second must not fill the disk).

The write check (spec T-124 §3 A4) uses its own connection that never waits for the lock, takes the
write lock for one statement that changes nothing, and rolls back. ``BEGIN IMMEDIATE`` alone would pass
on a read-only file. Its result is kept for ``WRITE_CHECK_SEC`` behind one lock, so a flood of anonymous
requests cannot keep the write lock busy. Limits: nothing reaches the disk, so a full disk is found by
the workers' ``error_class``; and a live task does not prove that its rounds succeed.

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

WRITE_CHECK_SEC = 10.0
_BUSY = frozenset({sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED})

log = structlog.get_logger(__name__)


def check_sqlite_write(path: Path) -> None:
    """Raise ``sqlite3.Error`` if the file cannot be written; a lock held by another writer is fine."""
    uri = path.absolute().as_uri() + "?mode=rw"  # never creates a missing file
    with closing(sqlite3.connect(uri, uri=True, timeout=0, isolation_level=None)) as connection:
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("UPDATE alembic_version SET version_num = version_num")
            connection.execute("ROLLBACK")
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode & 0xFF not in _BUSY:  # the low byte is the primary code
                raise


class ReadinessProbe:
    def __init__(self, database: Database, clock: Clock, workers: Mapping[str, asyncio.Task[None]]) -> None:
        self._database = database
        self._clock = clock
        self._workers = workers
        self._lock = asyncio.Lock()
        self._checked_at: float | None = None
        self._write_error: str | None = None
        self._reported: tuple[str, str] | None = None

    async def ready(self) -> bool:
        problem = self._stopped_worker() or await self._schema_problem() or await self._write_problem()
        if problem is not None and problem != self._reported:
            event, code = problem
            log.error(event, code=code)
        self._reported = problem
        return problem is None

    def _stopped_worker(self) -> tuple[str, str] | None:
        """A worker's loop only ends at shutdown: one that is done while the server runs has died."""
        return next((("worker_stopped", name) for name, task in self._workers.items() if task.done()), None)

    async def _schema_problem(self) -> tuple[str, str] | None:
        try:
            revision = await self._database.schema_revision()
        except Exception as exc:  # any database failure, no alembic_version table included
            return "database_not_readable", type(exc).__name__
        # another revision: `alembic upgrade head` not run, or the code is older than the database
        return None if revision == SCHEMA_REVISION else ("schema_mismatch", SCHEMA_REVISION)

    async def _write_problem(self) -> tuple[str, str] | None:
        async with self._lock:
            now = self._clock.monotonic()
            if self._checked_at is None or now - self._checked_at >= WRITE_CHECK_SEC:
                self._write_error = await self._try_write()
                self._checked_at = now
        return None if self._write_error is None else ("database_not_writable", self._write_error)

    async def _try_write(self) -> str | None:
        """The class name of the error, or ``None``. Only SQLite files are checked (the server's database, 02 §2)."""
        url = self._database.engine.url
        if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
            return None
        try:
            await asyncio.to_thread(check_sqlite_write, Path(url.database))
        except (sqlite3.Error, OSError) as exc:
            return type(exc).__name__
        return None
