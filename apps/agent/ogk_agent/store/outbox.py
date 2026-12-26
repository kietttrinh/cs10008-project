"""Write events to SQLite before sending them to the server.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from uuid import UUID, uuid4

import structlog
from ogk_core.domain.events import UsageEvent
from pydantic import ValidationError

from ogk_agent.store.child_paths import validate_child_id

_MAX_ROWS = 50_000
_MAX_BATCH = 500
_COMPACT_SKIP_ADDS = 100
_COMPACT_MIN_FREED = 1
_CORRUPTION_CODES = (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB)
_DOMAIN_QUERY = "CASE WHEN json_valid(body) THEN json_extract(body, '$.type') END = 'domain_query'"
log = structlog.get_logger()

type _DomainGroup = tuple[datetime, str, UUID, UUID, UUID]  # (bucket start `ts` in UTC, subject, device, child, policy)


class _IntegrityError(sqlite3.DatabaseError):
    """SQLite ran its check but reported damage in the file."""


class Outbox:
    """Keep pending events on disk using a connection owned by the calling thread.

    Owner: SV-Client · Task: T-014
    """

    def __init__(self, path: Path, *, clock: Callable[[], float] = monotonic, open_immediately: bool = True) -> None:
        self._path = path
        self._clock = clock
        self._compact_skip = 0
        self.health_code = "ok"
        self._connection: sqlite3.Connection | None = None
        self._closed = False
        if open_immediately:
            self.open()

    @property
    def _db(self) -> sqlite3.Connection:
        return self.open()

    def open(self) -> sqlite3.Connection:
        """Open the queue on the thread that will use it."""
        if self._closed:
            raise sqlite3.ProgrammingError("outbox_closed")
        if self._connection is not None:
            return self._connection
        try:
            self._connection = self._open()
        except sqlite3.DatabaseError as exc:
            # A busy or unwritable file may still contain valid events, so leave it alone.
            code = getattr(exc, "sqlite_errorcode", 0) & 0xFF  # Ignore SQLite's extended error bits.
            if not isinstance(exc, _IntegrityError) and code not in _CORRUPTION_CODES:
                raise
            self._quarantine()
            self._connection = self._open()
            self.health_code = "outbox_corrupt_recovered"
            log.warning(self.health_code)
        return self._connection

    def _open(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._path, isolation_level="IMMEDIATE")
        try:
            if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                raise _IntegrityError()
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA synchronous = NORMAL")
            # Overwrite every deleted row, so acknowledged events do not stay readable on free pages.
            db.execute("PRAGMA secure_delete = ON")
            self._prepare_table(db)
        except BaseException:
            db.close()
            raise
        return db

    @staticmethod
    def _prepare_table(db: sqlite3.Connection) -> None:
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """CREATE TABLE IF NOT EXISTS outbox (
                    eid TEXT PRIMARY KEY, body TEXT NOT NULL, created_mono REAL NOT NULL,
                    offered INTEGER NOT NULL DEFAULT 0
                )"""
            )
            if not any(column[1] == "offered" for column in db.execute("PRAGMA table_info(outbox)")):
                # Older queues cannot tell which rows might already be on the server.
                db.execute("ALTER TABLE outbox ADD COLUMN offered INTEGER NOT NULL DEFAULT 1")
            db.execute(
                f"CREATE INDEX IF NOT EXISTS outbox_queries ON outbox(eid) WHERE offered = 0 AND {_DOMAIN_QUERY}"
            )

    def _quarantine(self) -> None:
        prefix = self._path.name + f".corrupt-{uuid4().hex}"
        for suffix in ("", "-wal", "-shm"):
            source = self._path.with_name(self._path.name + suffix)
            if source.exists():
                source.replace(source.with_name(prefix + suffix))

    def add(self, event: UsageEvent) -> None:
        """Commit the event and any capacity changes in the same transaction."""
        self.add_many([event])

    def add_many(self, events: Iterable[UsageEvent]) -> None:
        """Commit several events and the capacity change once, so a flush is one transaction (T-103)."""
        rows = [(str(event.eid), event.model_dump_json(), self._clock()) for event in events]
        if not rows:
            return
        with self._db:
            self._db.executemany(
                "INSERT INTO outbox(eid, body, created_mono, offered) VALUES (?, ?, ?, 0) ON CONFLICT(eid) DO NOTHING",
                rows,
            )
            if self.count() > _MAX_ROWS:
                if self._compact_skip > 0:
                    # Skip compaction for a few adds after a run that freed too little.
                    self._compact_skip -= 1
                elif self._compact_queries() < _COMPACT_MIN_FREED:
                    self._compact_skip = _COMPACT_SKIP_ADDS
                excess = self.count() - _MAX_ROWS
                if excess > 0:
                    self._db.execute(
                        "DELETE FROM outbox WHERE eid IN (SELECT eid FROM outbox ORDER BY eid LIMIT ?)", (excess,)
                    )

    def _compact_queries(self) -> int:
        groups: dict[_DomainGroup, UsageEvent] = {}
        removed: list[str] = []
        changed: set[_DomainGroup] = set()
        # An offered ID may already be on the server. Its payload must stay the same on retry.
        rows = self._db.execute(f"SELECT eid, body FROM outbox WHERE offered = 0 AND {_DOMAIN_QUERY} ORDER BY eid")  # noqa: S608
        for eid, body in rows:
            event = self._decode(eid, body)
            if event is None:
                removed.append(eid)
                continue
            # Merge only rows of the same bucket start (the exact `ts`, compared in UTC). A UTC hour can hold two
            # local days (Asia/Kathmandu midnight is 18:15 UTC), so rows of one hour must not merge (T-103).
            start = event.ts.replace(tzinfo=event.ts.tzinfo or UTC).astimezone(UTC)
            key = start, event.subject, event.device_id, event.child_id, event.policy_id
            first = groups.get(key)
            if first is None:
                groups[key] = event
                continue
            duration = min(3600, first.duration_sec + event.duration_sec)
            groups[key] = first.model_copy(update={"duration_sec": duration})
            changed.add(key)
            removed.append(eid)
        self._db.executemany(
            "UPDATE outbox SET body = ? WHERE eid = ?",
            ((groups[key].model_dump_json(), str(groups[key].eid)) for key in changed),
        )
        self._delete(removed)
        return len(removed)

    def batch(self, limit: int = _MAX_BATCH, *, exclude_children: Iterable[UUID | str] = ()) -> list[UsageEvent]:
        """Return up to 500 valid rows in ID order and retain them for retries.

        Rows whose `child_id` is in `exclude_children` are skipped without being marked offered,
        so a paused child's queued rows never block a sibling's uploads (T-084 §3.10).
        """
        limit = min(limit, _MAX_BATCH)
        if limit <= 0:
            return []
        excluded = {str(cid).lower() for cid in exclude_children}
        result: list[UsageEvent] = []
        invalid: list[str] = []
        with self._db:
            # Lock writers before reading so compaction cannot change what this batch offers.
            self._db.execute("BEGIN IMMEDIATE")
            rows = self._db.execute("SELECT eid, body FROM outbox ORDER BY eid")
            for eid, body in rows:
                event = self._decode(eid, body)
                if event is None:
                    invalid.append(eid)
                elif str(event.child_id) not in excluded:
                    result.append(event)
                if len(result) == limit:
                    break
            rows.close()
            self._delete(invalid)
            self._db.executemany(
                "UPDATE outbox SET offered = 1 WHERE eid = ? AND offered = 0", ((str(event.eid),) for event in result)
            )
        return result

    @staticmethod
    def _decode(eid: str, body: str) -> UsageEvent | None:
        try:
            event = UsageEvent.model_validate_json(body)
        except ValidationError:
            return None
        return event if str(event.eid) == eid else None

    def delete(self, eids: Iterable[UUID | str]) -> None:
        """Remove just the event IDs confirmed by the server."""
        with self._db:
            self._delete(str(eid) for eid in eids)

    def _delete(self, eids: Iterable[str]) -> None:
        self._db.executemany("DELETE FROM outbox WHERE eid = ?", ((eid,) for eid in eids))

    def holds_all(self, eids: Iterable[UUID | str]) -> bool:
        """True when every one of these event IDs is still queued (a purge or a receipt would have removed it).

        One range query: IDs sort as text in the table, so the batch lies between its smallest and largest ID.

        Owner: SV-Client · Task: T-106
        """
        wanted = {str(eid).lower() for eid in eids}  # the table keeps the canonical lower-case text
        if not wanted:
            return True
        rows = self._db.execute("SELECT eid FROM outbox WHERE eid BETWEEN ? AND ?", (min(wanted), max(wanted)))
        return wanted <= {row[0] for row in rows}

    def count(self) -> int:
        """Return the number of queued rows."""
        count: int = self._db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
        return count

    def clear(self) -> None:
        """Purge the active queue and any copies set aside during recovery."""
        with self._db:
            self._db.execute("DELETE FROM outbox")
        self._compact_skip = 0
        self._purge_free_pages_and_quarantine()

    def clear_child(self, child_id: UUID | str) -> int:
        """Delete one child's rows (plus any unparseable rows) and scrub freed pages, WAL, and recovery copies.

        Queries `body` directly instead of duplicating `child_id` in a separate column:
        `clear_child` runs only on purge/deprovision and is immediately followed by `VACUUM`,
        which rewrites the whole file anyway, while avoiding schema drift with `body`.
        Rows whose `body` is not valid JSON are deleted as well because they can never be
        uploaded and may belong to the child being erased. Quarantine archives (`*.corrupt-*`)
        are also removed because a damaged database copy cannot be split per child, and
        erasing the child's data wins over keeping a damaged copy.

        Owner: SV-Client · Task: T-084
        """
        cid = validate_child_id(child_id)
        with self._db:
            cursor = self._db.execute(
                """DELETE FROM outbox
                WHERE CASE
                    WHEN NOT json_valid(body) THEN 1
                    ELSE lower(json_extract(body, '$.child_id')) = ?
                END""",
                (cid,),
            )
            deleted = cursor.rowcount
        self._compact_skip = 0
        self._purge_free_pages_and_quarantine()
        return deleted

    def _purge_free_pages_and_quarantine(self) -> None:
        """Rebuild the database, truncate the WAL, and unlink recovery copies that may hold old rows."""
        # Rebuild the file to drop free pages left by deletes that did not overwrite them.
        self._db.execute("VACUUM")
        # A busy checkpoint does not raise. Deleted rows can survive in the WAL, so the purge is not done.
        busy = self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
        if busy:
            raise sqlite3.OperationalError("outbox_checkpoint_busy")
        prefix = self._path.name + ".corrupt-"
        for item in self._path.parent.iterdir():
            archive = item.name.removeprefix(prefix)
            if archive != item.name and re.fullmatch("[0-9a-f]{32}(?:-wal|-shm)?", archive):
                item.unlink(missing_ok=True)

    def close(self) -> None:
        """Release the database connection."""
        if self._connection is not None:
            self._connection.close()
            self._connection = None
        self._closed = True
