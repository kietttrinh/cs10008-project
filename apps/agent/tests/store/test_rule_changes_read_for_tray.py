"""Check how the tray read tells an empty history from an unavailable one."""

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest
from ogk_agent.store.rule_changes import (
    MAX_FILE_BYTES,
    MAX_HEADER_BYTES,
    MAX_ITEMS_BYTES,
    MAX_TRAY_LINES,
    RuleChangeStore,
    RuleChangesUnavailable,
)
from ogk_core.domain.policy import safe_default_policy
from ogk_core.domain.rule_diff import RuleChange, RuleChangeCode, RulesSnapshot

_ISSUED_AT = datetime(2026, 4, 15, 19, 30, tzinfo=UTC)


@pytest.fixture
def log_path(tmp_path: Path) -> Path:
    return tmp_path / "rule_changes.jsonl"


def _commit(log_path: Path, items: tuple[RuleChange, ...] = ()) -> RuleChangeStore:
    store = RuleChangeStore(log_path)
    snapshot = RulesSnapshot.from_policy(safe_default_policy(child_id="child", now=_ISSUED_AT))
    store.commit(2, snapshot, items)
    return store


def _row(version: int) -> RuleChange:
    return RuleChange(
        version=version,
        ts=_ISSUED_AT.isoformat(),
        actor_display=f"Parent {version}",
        action_code=RuleChangeCode.APP_BLOCKED,
        target="game.exe",
        params={},
    )


def test_nt5_missing_log_is_reported_as_missing(log_path: Path) -> None:
    assert RuleChangeStore(log_path).read_for_tray() is None


def test_nt5_valid_empty_log_reads_as_empty(log_path: Path) -> None:
    result = _commit(log_path).read_for_tray()
    assert result is not None
    assert result.items == ()
    assert result.corrupt_lines == 0


def test_nt5_unreadable_log_raises_unavailable(log_path: Path) -> None:
    store = _commit(log_path)
    with (
        patch.object(Path, "open", side_effect=PermissionError("file is locked")),
        pytest.raises(RuleChangesUnavailable) as caught,
    ):
        store.read_for_tray()
    assert isinstance(caught.value, OSError)


@pytest.mark.parametrize("damage", ["empty", "invalid-header"])
def test_nt5_unusable_header_raises_unavailable(log_path: Path, damage: str) -> None:
    store = _commit(log_path)
    log_path.write_bytes(b"" if damage == "empty" else b'{"v":1,"processed_version":2,"snapshot":{}}\n')
    with pytest.raises(RuleChangesUnavailable):
        store.read_for_tray()


@pytest.mark.parametrize("damage", ["oversized-header", "oversized-file"])
def test_nt5_size_guards_reject_an_otherwise_valid_log(log_path: Path, damage: str) -> None:
    # Pad a VALID log with JSON whitespace, so only the size guard can be the reason for the refusal.
    store = _commit(log_path, (_row(1),))
    header, *rows = log_path.read_bytes().splitlines()
    if damage == "oversized-header":
        header = header + b" " * (MAX_HEADER_BYTES + 1)
    else:
        rows.append(b" " * (MAX_FILE_BYTES + 1))
    log_path.write_bytes(b"\n".join([header, *rows, b""]))
    with pytest.raises(RuleChangesUnavailable):
        store.read_for_tray()


def test_nt5_read_for_tray_returns_as_many_rows_as_asked(log_path: Path) -> None:
    # The reply builder caps the list at 100 AFTER validation, so the store must not cap first:
    # older valid rows have to be able to backfill rows the builder rejects.
    store = _commit(log_path, (_row(1),))
    header, row = log_path.read_bytes().splitlines()
    log_path.write_bytes(b"\n".join([header, *([row] * 130), b""]))
    result = store.read_for_tray(limit=130)
    assert result is not None
    assert len(result.items) == 130
    assert len(store.read_for_tray(limit=100).items) == 100  # type: ignore[union-attr]
    assert len(store.read()) == 100  # the T-075 contract is unchanged


def test_nt5_all_rows_invalid_raises_unavailable(log_path: Path) -> None:
    store = _commit(log_path, (_row(3),))
    # The valid JSON row is newer than the header and must be rejected alongside the broken JSON.
    with log_path.open("ab") as handle:
        handle.write(b"invalid JSON\n")
    with pytest.raises(RuleChangesUnavailable):
        store.read_for_tray()


def test_nt5_partly_damaged_log_still_returns_valid_rows(log_path: Path) -> None:
    older, newer = _row(1), _row(2)
    store = _commit(log_path, (older, newer))
    lines = log_path.read_bytes().splitlines()
    log_path.write_bytes(b"\n".join([lines[0], lines[1], b"invalid JSON", lines[2], b""]))
    result = store.read_for_tray()
    assert result is not None
    assert result.items == store.read() == (newer.as_view(), older.as_view())
    assert result.corrupt_lines == 1
    limited = store.read_for_tray(limit=1)
    assert limited is not None
    assert limited.items == (newer.as_view(),)
    assert limited.corrupt_lines == 1


def test_nt5_read_for_tray_leaves_read_contract_unchanged(log_path: Path) -> None:
    store = RuleChangeStore(log_path)
    assert store.read() == ()
    _commit(log_path)
    assert store.read() == ()
    with patch.object(Path, "open", side_effect=OSError("disk is unavailable")):
        assert store.read() == ()
    log_path.write_bytes(b"invalid header\n")
    assert store.read() == ()
    with pytest.raises(RuleChangesUnavailable):
        store.read_for_tray()
    assert store.read() == ()


def test_nt5_a_padded_log_is_not_parsed_in_full(log_path: Path) -> None:
    """The file may be 9 MB of junk lines. Only the newest ones are parsed, so one tray query stays cheap."""
    _commit(log_path, (_row(1),))
    with log_path.open("ab") as handle:
        handle.write(b"\n" * 20_000 + _row(2).model_dump_json().encode("utf-8") + b"\n")
    parse = RuleChange.model_validate_json
    with patch.object(RuleChange, "model_validate_json", side_effect=parse) as parsed:
        result = RuleChangeStore(log_path).read_for_tray(limit=MAX_FILE_BYTES)
    assert result is not None
    assert [item["target"] for item in result.items] == ["game.exe"]
    assert parsed.call_count == MAX_TRAY_LINES


def _command_row() -> RuleChange:
    """A command has no policy version and can arrive before the first policy.

    Owner: SV-Client · Task: T-075
    """
    return RuleChange.model_validate_json(
        '{"version":0,"ts":"2026-04-15T19:30:00+00:00","actor_display":"Parent",'
        '"action_code":"command.lock","target":"Family PC","params":{}}'
    )


def test_t075_command_before_first_policy_is_deduplicated_on_disk(log_path: Path) -> None:
    row = _command_row()
    cmd_id = str(uuid4())
    RuleChangeStore(log_path).append_command(cmd_id, row)
    reopened = RuleChangeStore(log_path)
    state = reopened.load()
    assert state is not None
    assert state.processed_version == 0
    assert state.snapshot is None
    reopened.append_command(cmd_id, row)
    assert reopened.read() == (row.as_view(),)
    assert cmd_id not in str(reopened.read_for_tray())


@pytest.mark.parametrize("oversize", [False, True])
def test_t075_add_command_preserves_old_baseline_and_shares_both_bounds(log_path: Path, oversize: bool) -> None:
    old = _row(2)
    if oversize:
        old = old.model_copy(update={"params": {"long_text": "x" * 1100}})
    store = _commit(log_path, (old,) * 100)
    header, *rows = log_path.read_bytes().splitlines(keepends=True)
    # A file created before command history had only these three header fields.
    log_path.write_bytes(header.replace(b',"last_cmd_ids":[]', b"") + b"".join(rows))
    before = store.load()
    assert before is not None
    store.append_command(str(uuid4()), _command_row())
    after = store.load()
    assert after is not None
    assert (after.processed_version, after.snapshot) == (before.processed_version, before.snapshot)
    assert after.items[-1] == _command_row()
    assert len(after.items) < 100 if oversize else len(after.items) == 100
    assert sum(map(len, log_path.read_bytes().splitlines(keepends=True)[1:])) <= MAX_ITEMS_BYTES
