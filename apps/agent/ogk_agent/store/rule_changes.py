"""Keep the policy baseline and history together so recovery can replay an entire change.

Owner: SV-Client · Task: T-075
"""

from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, BinaryIO
from uuid import uuid4

import structlog
from ogk_core.domain.rule_diff import (
    MAX_APP_RULES,
    MAX_CATEGORIES,
    MAX_DOMAIN_RULES,
    RuleChange,
    RuleChangeView,
    RulesSnapshot,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ogk_agent.store.atomic import replace_with_retry

RULE_CHANGES_FILENAME = "rule_changes.jsonl"
MAX_ITEMS = 100
# Only the items are bounded tightly. The header snapshot can be as large as a valid policy,
# otherwise one large policy would stop the log for good.
MAX_ITEMS_BYTES = 64 * 1024
# Worst case of one JSON entry in the snapshot: a 253-character host name, a 255-character app name
# (six bytes per character if every one is escaped) plus its hash, a 32-character category plus its verdict.
_DOMAIN_ENTRY_BYTES = 300
_APP_ENTRY_BYTES = 255 * 6 + 170
_CATEGORY_ENTRY_BYTES = 64
_HEADER_FIXED_BYTES = 16 * 1024  # quotas, schedule, budgets, header keys and recent command IDs
MAX_HEADER_BYTES = (
    MAX_DOMAIN_RULES * _DOMAIN_ENTRY_BYTES
    + MAX_APP_RULES * _APP_ENTRY_BYTES
    + MAX_CATEGORIES * _CATEGORY_ENTRY_BYTES
    + _HEADER_FIXED_BYTES
)
MAX_FILE_BYTES = MAX_HEADER_BYTES + MAX_ITEMS_BYTES
# Lines a tray read may parse, newest first. Our own files hold at most MAX_ITEMS rows, but a file edited by hand can
# hold millions of short junk lines within the byte limit, and only one tray read may run at a time.
MAX_TRAY_LINES = 500

log = structlog.get_logger()


class RuleChangesUnavailable(OSError):
    """Treat unusable stored data as a read failure so callers can retry both the same way."""


@dataclass(frozen=True, slots=True)
class RuleChangesRead:
    """Carry newest-first rows and the count of damaged lines from the same read."""

    items: tuple[RuleChangeView, ...]
    corrupt_lines: int


class _Header(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    v: Annotated[int, Field(ge=1, le=1)]
    processed_version: Annotated[int, Field(ge=0)]
    snapshot: RulesSnapshot | None
    last_cmd_ids: Annotated[tuple[Annotated[str, Field(max_length=36)], ...], Field(max_length=MAX_ITEMS)] = ()


@dataclass(frozen=True, slots=True)
class RuleChangeState:
    """Keep history in file order so a writer can drop the oldest entries first.

    Owner: SV-Client · Task: T-075
    """

    processed_version: int
    snapshot: RulesSnapshot | None
    items: tuple[RuleChange, ...]
    corrupt_lines: int
    last_cmd_ids: tuple[str, ...]


class RuleChangeStore:
    """Read and replace the local history at a path chosen by the agent.

    Owner: SV-Client · Task: T-075
    """

    def __init__(self, path: Path) -> None:
        self._path = path

    def load(self) -> RuleChangeState | None:
        """Read a bounded file and keep valid items only if the baseline is usable.

        Owner: SV-Client · Task: T-075
        """
        try:
            return self._load()
        except FileNotFoundError:
            return None
        except RuleChangesUnavailable:
            log.warning("rule_changes_state_discarded")
            return None

    def _load(self, keep: int | None = MAX_ITEMS, *, examine: int | None = None) -> RuleChangeState | None:
        """Read the log. `keep` caps the valid rows returned; `examine` caps the newest lines parsed at all."""
        # Opening once keeps the missing-file check tied to the file we actually read.
        try:
            handle = self._path.open("rb")
        except FileNotFoundError:
            return None
        with handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            raise RuleChangesUnavailable("rule_changes_state_discarded")
        # JSON escapes embedded line feeds. Split bytes so a Unicode line separator in a name is safe.
        header_line, *lines = raw.removesuffix(b"\n").split(b"\n")
        if len(header_line) + 1 > MAX_HEADER_BYTES:
            raise RuleChangesUnavailable("rule_changes_state_discarded")
        try:
            header = _Header.model_validate_json(header_line)
        except ValidationError:
            raise RuleChangesUnavailable("rule_changes_state_discarded") from None

        if (header.snapshot is None) != (header.processed_version == 0):
            raise RuleChangesUnavailable("rule_changes_state_discarded")

        items: list[RuleChange] = []
        corrupt_lines = 0
        for line in lines if examine is None else lines[-examine:]:
            try:
                item = RuleChange.model_validate_json(line)
            except ValidationError:
                corrupt_lines += 1
                continue
            if not self._valid_version(item, header.processed_version):
                corrupt_lines += 1
                continue
            items.append(item)
        kept = items if keep is None else items[-keep:]
        return RuleChangeState(
            header.processed_version, header.snapshot, tuple(kept), corrupt_lines, header.last_cmd_ids
        )

    @staticmethod
    def _valid_version(item: RuleChange, processed_version: int) -> bool:
        if item.action_code.startswith("command."):
            return item.version == 0  # A command never creates a policy version.
        return 0 < item.version <= processed_version and bool(item.actor_display)

    def read(self, limit: int = MAX_ITEMS) -> tuple[RuleChangeView, ...]:
        """Return the newest audit items first, capped at the tray's limit.

        Owner: SV-Client · Task: T-075
        """
        if limit <= 0:
            return ()
        try:
            state = self.load()
        except OSError:
            # A tray read can be retried. A writer must see the error to preserve the existing log.
            return ()
        if state is None:
            return ()
        return tuple(item.as_view() for item in reversed(state.items[-limit:]))

    def read_for_tray(self, limit: int = MAX_ITEMS) -> RuleChangesRead | None:
        """Return None for a missing file and raise when its history cannot be read."""
        try:
            # No cap on valid rows: the builder caps AFTER its own validation. The parsing effort is capped.
            state = self._load(keep=None, examine=MAX_TRAY_LINES)
        except RuleChangesUnavailable:
            raise
        except OSError:
            raise RuleChangesUnavailable("rule_changes_read_failed") from None
        if state is None:
            return None
        if state.corrupt_lines and not state.items:
            raise RuleChangesUnavailable("rule_changes_all_rows_invalid")
        items = tuple(item.as_view() for item in reversed(state.items[-limit:])) if limit > 0 else ()
        return RuleChangesRead(items, state.corrupt_lines)

    def append_command(self, cmd_id: str, item: RuleChange) -> None:
        """Save the command and its replay marker in the same replacement.

        Owner: SV-Client · Task: T-075
        """
        state = self.load()
        if state is None:
            self.commit(0, None, (item,), last_cmd_ids=(cmd_id,))
        elif cmd_id not in state.last_cmd_ids:
            self.commit(
                state.processed_version,
                state.snapshot,
                (*state.items, item),
                last_cmd_ids=(*state.last_cmd_ids, cmd_id)[-MAX_ITEMS:],
            )

    def commit(
        self,
        processed_version: int,
        snapshot: RulesSnapshot | None,
        items: tuple[RuleChange, ...],
        *,
        last_cmd_ids: tuple[str, ...] = (),
    ) -> None:
        """Commit the new baseline and as much recent history as fits in the item budget.

        Owner: SV-Client · Task: T-075
        """
        header = self._line(
            _Header(v=1, processed_version=processed_version, snapshot=snapshot, last_cmd_ids=last_cmd_ids)
        )
        if len(header) > MAX_HEADER_BYTES:
            # Dropping rules would make the next policy comparison give the wrong results.
            raise ValueError("rule_changes_snapshot_too_large")
        remaining = MAX_ITEMS_BYTES
        kept: list[bytes] = []
        for item in reversed(items[-MAX_ITEMS:]):
            line = self._line(item)
            if len(line) > remaining:
                break
            kept.append(line)
            remaining -= len(line)
        self._replace(header + b"".join(reversed(kept)))

    @staticmethod
    def _line(record: BaseModel) -> bytes:
        return record.model_dump_json().encode("utf-8") + b"\n"

    def _replace(self, raw: bytes) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        # A temporary file on the same volume lets the rename replace everything at once.
        temp = self._path.with_name(f"{self._path.name}.{uuid4().hex}.tmp")
        try:
            with temp.open("xb") as handle:
                self._write_temp(handle, raw)
            replace_with_retry(temp, self._path)
        except BaseException:
            with contextlib.suppress(OSError):
                temp.unlink(missing_ok=True)
            raise

    @staticmethod
    def _write_temp(handle: BinaryIO, raw: bytes) -> None:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
