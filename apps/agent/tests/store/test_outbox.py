"""Exercise the local queue using real SQLite files.

Owner: SV-Client · Task: T-014
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import pytest
from ogk_agent.store import outbox as outbox_module
from ogk_agent.store.outbox import Outbox
from ogk_core.domain.events import UsageEvent

START = datetime(2026, 12, 2, tzinfo=UTC)


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "outbox.db"


@pytest.fixture
def queue(path: Path) -> Iterator[Outbox]:
    outbox = Outbox(path)
    yield outbox
    outbox.close()


def event(number: int, **changes: object) -> UsageEvent:
    fields = dict(
        eid=UUID(int=number),
        ts=START,
        device_id=UUID(int=1),
        child_id=UUID(int=2),
        type="blocked_app",
        subject="game.exe",
        duration_sec=0,
        policy_id=UUID(int=3),
    )
    return UsageEvent.model_validate(fields | changes)


def test_f4_6_crash_mid_flush_resends(path: Path) -> None:
    with closing(Outbox(path)) as queue:
        for number in reversed(range(1, 503)):
            queue.add(event(number))
        queue.add(event(1))
        assert queue.count() == 502
        sent = queue.batch(900)
        assert sent == [event(number) for number in range(1, 501)]
    with closing(Outbox(path)) as restarted:
        assert restarted.batch() == sent
        restarted.delete([event(1).eid, event(3).eid, UUID(int=999)])
        assert restarted.batch(3) == [event(2), event(4), event(5)]
        assert restarted.batch(0) == restarted.batch(-1) == []
        restarted.delete([])
        restarted.clear()
        assert restarted.count() == 0
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)


def test_f4_6_outbox_cap_aggregates_domain_queries(queue: Outbox, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(outbox_module, "_MAX_ROWS", 5)
    first = event(2, type="domain_query", subject="games.test", duration_sec=3300)
    local_time = START.astimezone(timezone(timedelta(hours=7)))  # the same instant written with another offset
    second = event(3, type="domain_query", subject="games.test", duration_sec=600, ts=local_time)
    next_hour = event(4, type="domain_query", subject="games.test", ts=START + timedelta(hours=1))
    other_policy = event(5, type="domain_query", subject="games.test", policy_id=UUID(int=4))
    other_subject = event(6, type="domain_query", subject="other.test")
    for row in (event(1), first, second, next_hour, other_policy, other_subject):
        queue.add(row)
    assert queue.count() == 5
    queue.add(event(7))
    assert queue.batch() == [
        first.model_copy(update={"duration_sec": 3600}),
        next_hour,
        other_policy,
        other_subject,
        event(7),
    ]


def test_t103_outbox_compaction_only_merges_rows_of_the_same_bucket_start(
    queue: Outbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two rows in one UTC hour but with different `ts` may sit on two local days (Kathmandu midnight is 18:15Z)."""
    monkeypatch.setattr(outbox_module, "_MAX_ROWS", 3)
    kathmandu_evening = datetime(2026, 12, 2, 18, 0, tzinfo=UTC)
    after_midnight = datetime(2026, 12, 2, 18, 15, tzinfo=UTC)
    before = event(2, type="domain_query", subject="games.test", duration_sec=600, ts=kathmandu_evening)
    after = event(3, type="domain_query", subject="games.test", duration_sec=600, ts=after_midnight)
    for row in (event(1), before, after, event(4)):
        queue.add(row)
    assert queue.batch() == [before, after, event(4)]  # nothing merged: the oldest row went instead


def test_t103_add_many_writes_every_row_once_and_ignores_duplicates(queue: Outbox) -> None:
    queue.add_many([event(1), event(2), event(2), event(3)])
    queue.add_many([])
    assert queue.count() == 3
    assert queue.batch() == [event(1), event(2), event(3)]


def test_t103_add_many_rolls_back_when_the_second_insert_fails(queue: Outbox) -> None:
    # Fail only after the first insert is visible inside the transaction. ABORT leaves rollback to the caller.
    queue.open().execute(
        """CREATE TEMP TRIGGER reject_second_insert BEFORE INSERT ON outbox
        WHEN (SELECT count(*) FROM outbox) = 1
        BEGIN SELECT RAISE(ABORT, 'second insert rejected'); END"""
    )
    with pytest.raises(sqlite3.IntegrityError, match="second insert rejected"):
        queue.add_many([event(1), event(2)])
    assert queue.count() == 0


def test_t103_add_many_applies_the_cap_once_after_all_rows(queue: Outbox, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(outbox_module, "_MAX_ROWS", 3)
    queue.add_many([event(number) for number in range(1, 6)])
    assert queue.count() == 3
    assert queue.batch() == [event(3), event(4), event(5)]


def test_f4_6_outbox_default_cap_drops_the_oldest_row(queue: Outbox, path: Path) -> None:
    first = event(1)
    body = first.model_dump_json()
    eids = (str(UUID(int=number)) for number in range(1, 50_001))
    with closing(sqlite3.connect(path)) as db, db:
        db.executemany(
            "INSERT INTO outbox(eid, body, created_mono) VALUES (?, ?, 0)",
            ((eid, body.replace(str(first.eid), eid, 1)) for eid in eids),
        )
    queue.add(event(50_001))
    assert queue.count() == 50_000
    assert queue.batch(1) == [event(2)]


def test_f4_6_outbox_never_changes_a_payload_already_offered(
    path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(outbox_module, "_MAX_ROWS", 3)
    offered = event(2, type="domain_query", subject="games.test", duration_sec=60)
    fresh = event(3, type="domain_query", subject="games.test", duration_sec=120)
    with closing(Outbox(path)) as queue:
        queue.add(event(1))
        queue.add(offered)
        assert queue.batch() == [event(1), offered]
    with closing(Outbox(path)) as queue:
        queue.add(fresh)
        queue.add(event(4))
        assert queue.batch() == [offered, fresh, event(4)]


def test_f4_6_outbox_removes_invalid_rows_and_fills_batch(queue: Outbox, path: Path) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.executemany(
            "INSERT INTO outbox(eid, body, created_mono) VALUES (?, ?, 0)",
            [(str(event(1).eid), "bad json"), (str(event(2).eid), event(5).model_dump_json())],
        )
    queue.add(event(3))
    queue.add(event(4))
    assert queue.batch(2) == [event(3), event(4)]
    assert queue.count() == 2


def test_f4_6_outbox_skips_compaction_after_empty_run(
    queue: Outbox,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(outbox_module, "_MAX_ROWS", 3)
    monkeypatch.setattr(outbox_module, "_COMPACT_SKIP_ADDS", 3)
    calls = 0
    original = queue._compact_queries

    def count_compactions() -> int:
        nonlocal calls
        calls += 1
        return original()

    monkeypatch.setattr(queue, "_compact_queries", count_compactions)
    for number in range(1, 4):
        queue.add(event(number))
    # First add past the cap runs compaction, frees nothing, and starts the cooldown.
    queue.add(event(4))
    assert calls == 1
    for number in range(5, 8):
        queue.add(event(number))
    assert calls == 1
    # Once the cooldown finishes, the next add at the cap tries compaction again.
    queue.add(event(8))
    assert calls == 2
    assert queue.count() == 3
    assert queue.batch() == [event(6), event(7), event(8)]


def test_f4_6_outbox_recovers_corruption(path: Path) -> None:
    damaged = b"not a sqlite database"
    path.write_bytes(damaged)
    with closing(Outbox(path)) as queue:
        assert queue.health_code == "outbox_corrupt_recovered"
        assert queue._db.execute("PRAGMA secure_delete").fetchone() == (1,)
        assert [item.read_bytes() for item in path.parent.glob("outbox.db.corrupt-*")] == [damaged]
        unrelated = path.with_name("outbox.db.corrupt-notes")
        unrelated.write_text("notes", encoding="utf-8")
        queue.add(event(1))
        assert queue.batch() == [event(1)]
        queue.clear()
        assert list(path.parent.glob("outbox.db.corrupt-*")) == [unrelated]
    with closing(Outbox(path)) as queue:
        assert queue.health_code == "ok"
        assert queue._db.execute("PRAGMA secure_delete").fetchone() == (1,)


def test_f4_6_outbox_clear_fails_while_a_reader_keeps_the_wal(queue: Outbox, path: Path) -> None:
    queue.add(event(1))
    copy = path.with_name("outbox.db.corrupt-" + "0" * 32)
    copy.write_bytes(b"old rows")
    queue._db.execute("PRAGMA busy_timeout = 0")  # report busy at once instead of waiting five seconds
    with closing(sqlite3.connect(path, isolation_level=None)) as reader:
        reader.execute("BEGIN")
        assert reader.execute("SELECT COUNT(*) FROM outbox").fetchone() == (1,)
        with pytest.raises(sqlite3.OperationalError, match=r"^outbox_checkpoint_busy$"):
            queue.clear()
        assert queue.count() == 0
        assert copy.exists()
    queue.clear()
    assert path.with_name("outbox.db-wal").stat().st_size == 0
    assert not copy.exists()


def test_f4_6_outbox_clear_reports_a_copy_it_cannot_remove(queue: Outbox, path: Path) -> None:
    queue.add(event(1))
    # A directory cannot be unlinked on any supported system, so no mock is needed.
    stuck = path.with_name("outbox.db.corrupt-" + "0" * 32)
    stuck.mkdir()
    with pytest.raises(OSError):
        queue.clear()
    assert queue.count() == 0
    assert stuck.exists()


def stored_bytes(path: Path) -> bytes:
    files = (path.with_name(path.name + suffix) for suffix in ("", "-wal", "-shm"))
    return b"".join(file.read_bytes() for file in files if file.exists())


@pytest.mark.parametrize("older_build", [False, True])
def test_nt2_outbox_clear_leaves_no_acknowledged_event_on_disk(queue: Outbox, path: Path, older_build: bool) -> None:
    marker = "purge-marker-7q"
    for number in range(1, 201):  # enough rows to fill several pages, so deleting them frees whole pages
        queue.add(event(number, subject=f"{marker}.{'x' * 200}.test"))
    assert marker.encode() in stored_bytes(path)
    sent = queue.batch()
    if older_build:
        # Earlier builds deleted without overwriting, which leaves the payload on free pages.
        with closing(sqlite3.connect(path)) as db:
            db.execute("PRAGMA secure_delete = OFF")
            with db:
                db.execute("DELETE FROM outbox")
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        assert marker.encode() in path.read_bytes()
    else:
        queue.delete(item.eid for item in sent)
    assert queue.count() == 0
    queue.clear()
    assert marker.encode() not in stored_bytes(path)


def test_f4_6_outbox_clear_fails_when_the_rebuild_finds_the_database_busy(queue: Outbox, path: Path) -> None:
    queue.add(event(1))
    queue._db.execute("PRAGMA busy_timeout = 0")
    with closing(sqlite3.connect(path, isolation_level=None)) as writer:

        def lock_before_rebuild(statement: str) -> None:
            # Runs after the delete has committed, so only the rebuild meets this real write lock.
            if statement == "VACUUM":
                writer.execute("BEGIN IMMEDIATE")

        queue._db.set_trace_callback(lock_before_rebuild)
        with pytest.raises(sqlite3.OperationalError, match="database is locked"):
            queue.clear()
        queue._db.set_trace_callback(None)
        assert writer.in_transaction
        assert queue.count() == 0


def test_t106_holds_all_tells_a_purged_or_partly_confirmed_batch_from_a_queued_one(tmp_path: Path) -> None:
    """The sync client asks this before it sends bytes that it kept in memory."""
    box = Outbox(tmp_path / "outbox.sqlite3")
    try:
        events = [event(value) for value in range(1, 5)]
        for item in events:
            box.add(item)
        eids = [item.eid for item in events]
        assert box.holds_all([])
        assert box.holds_all(eids)
        assert box.holds_all(str(eid) for eid in eids[:2])
        assert box.holds_all(str(eid).upper() for eid in eids)  # the same IDs, spelled in capitals
        box.delete([eids[1]])  # one row confirmed: the old batch is no longer whole
        assert not box.holds_all(eids)
        assert box.holds_all([eids[0], eids[2]])
        box.clear()
        assert not box.holds_all(eids)
    finally:
        box.close()


def test_purge_keeps_other_childs_rows(queue: Outbox) -> None:
    """Purging one child removes only that child's rows and preserves sibling order and format."""
    an_id = UUID("aaaaaaaa-1111-4111-8111-111111111111")
    minh_id = UUID("bbbbbbbb-2222-4222-8222-222222222222")
    rows = [
        event(1, child_id=an_id, subject="an-app-1.exe"),
        event(2, child_id=minh_id, subject="minh-app-1.exe"),
        event(3, child_id=an_id, subject="an-app-2.exe"),
        event(4, child_id=minh_id, subject="minh-app-2.exe"),
    ]
    queue.add_many(rows)
    # Mark the first two rows offered to make sure offered rows for the target child are purged too.
    assert queue.batch(2) == rows[:2]

    deleted = queue.clear_child(an_id)
    assert deleted == 2
    assert queue.count() == 2
    assert queue.batch() == [rows[1], rows[3]]


def test_clear_child_erases_child_bytes_and_quarantine_files_from_disk(queue: Outbox, path: Path) -> None:
    """Deleted child bytes must not linger on free pages, in the WAL, or in quarantine archives."""
    an_id = UUID("aaaaaaaa-1111-4111-8111-111111111111")
    minh_id = UUID("bbbbbbbb-2222-4222-8222-222222222222")
    an_marker = "an-purge-marker-9z"
    minh_marker = "minh-keep-marker-4k"
    for number in range(1, 151):
        queue.add(event(number, child_id=an_id, subject=f"{an_marker}.{'x' * 200}.test"))
    minh_row = event(200, child_id=minh_id, subject=f"{minh_marker}.test")
    queue.add(minh_row)

    quarantined = path.with_name("outbox.db.corrupt-" + "a" * 32)
    quarantined.write_bytes(b"damaged db that might hold an_id")
    unrelated = path.with_name("outbox.db.corrupt-notes")
    unrelated.write_text("notes", encoding="utf-8")

    assert an_marker.encode() in stored_bytes(path)
    queue.clear_child(str(an_id))

    assert an_marker.encode() not in stored_bytes(path)
    assert queue.batch() == [minh_row]
    assert not quarantined.exists()
    assert unrelated.exists()


def test_clear_child_raises_busy_while_reader_keeps_wal(queue: Outbox, path: Path) -> None:
    an_id = UUID("aaaaaaaa-1111-4111-8111-111111111111")
    minh_id = UUID("bbbbbbbb-2222-4222-8222-222222222222")
    queue.add_many([event(1, child_id=an_id), event(2, child_id=minh_id)])
    quarantined = path.with_name("outbox.db.corrupt-" + "0" * 32)
    quarantined.write_bytes(b"old rows")
    queue._db.execute("PRAGMA busy_timeout = 0")
    with closing(sqlite3.connect(path, isolation_level=None)) as reader:
        reader.execute("BEGIN")
        assert reader.execute("SELECT COUNT(*) FROM outbox").fetchone() == (2,)
        with pytest.raises(sqlite3.OperationalError, match=r"^outbox_checkpoint_busy$"):
            queue.clear_child(an_id)
        assert queue.count() == 1
        assert quarantined.exists()
    queue.clear_child(an_id)
    assert path.with_name("outbox.db-wal").stat().st_size == 0
    assert not quarantined.exists()
    assert queue.batch() == [event(2, child_id=minh_id)]


def test_clear_child_rejects_invalid_child_id(queue: Outbox) -> None:
    with pytest.raises(ValueError, match="invalid_child_id"):
        queue.clear_child("not-a-uuid")


def test_clear_child_deletes_invalid_json_rows_alongside_target_child(queue: Outbox, path: Path) -> None:
    """Rows with invalid JSON cannot be uploaded and may belong to the erased child, so clear_child removes them."""
    an_id = UUID("aaaaaaaa-1111-4111-8111-111111111111")
    minh_id = UUID("bbbbbbbb-2222-4222-8222-222222222222")
    an_row = event(1, child_id=an_id, subject="an.exe")
    minh_row = event(2, child_id=minh_id, subject="minh.exe")
    queue.add_many([an_row, minh_row])
    with closing(sqlite3.connect(path)) as db, db:
        db.executemany(
            "INSERT INTO outbox(eid, body, created_mono) VALUES (?, ?, 0)",
            [
                (str(UUID(int=3)), "not valid json"),
                (str(UUID(int=4)), '{"child_id": "truncated'),
            ],
        )

    deleted = queue.clear_child(an_id)
    assert deleted == 3
    assert queue.count() == 1
    assert queue.batch() == [minh_row]
