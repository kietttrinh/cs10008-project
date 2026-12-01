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
from ogk_core.domain.rule_diff import RuleChange, RuleChangeView, RulesSnapshot
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ogk_agent.store.atomic import replace_with_retry

RULE_CHANGES_FILENAME = "rule_changes.jsonl"
MAX_FILE_BYTES = 64 * 1024
MAX_ITEMS = 100

log = structlog.get_logger()


class _Header(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    v: Annotated[int, Field(ge=1, le=1)]
    processed_version: Annotated[int, Field(ge=1)]
    snapshot: RulesSnapshot


@dataclass(frozen=True, slots=True)
class RuleChangeState:
    """Keep history in file order so a writer can drop the oldest entries first.

    Owner: SV-Client · Task: T-075
    """

    processed_version: int
    snapshot: RulesSnapshot
    items: tuple[RuleChange, ...]
    corrupt_lines: int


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
            with self._path.open("rb") as handle:
                raw = handle.read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                log.warning("rule_changes_state_discarded")
                return None
            # JSON escapes embedded line feeds. Split bytes so a Unicode line separator in a name is safe.
            header_line, *lines = raw.removesuffix(b"\n").split(b"\n")
            header = _Header.model_validate_json(header_line)
        except FileNotFoundError:
            return None
        except ValidationError:
            log.warning("rule_changes_state_discarded")
            return None

        items: list[RuleChange] = []
        corrupt_lines = 0
        for line in lines:
            try:
                item = RuleChange.model_validate_json(line)
            except ValidationError:
                corrupt_lines += 1
                continue
            if item.version > header.processed_version:
                corrupt_lines += 1
                continue
            items.append(item)
        return RuleChangeState(header.processed_version, header.snapshot, tuple(items[-MAX_ITEMS:]), corrupt_lines)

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

    def commit(self, processed_version: int, snapshot: RulesSnapshot, items: tuple[RuleChange, ...]) -> None:
        """Commit the new baseline and as much recent history as fits in one file.

        Owner: SV-Client · Task: T-075
        """
        header = self._line(_Header(v=1, processed_version=processed_version, snapshot=snapshot))
        remaining = MAX_FILE_BYTES - len(header)
        if remaining < 0:
            # Dropping rules would make the next policy comparison give the wrong results.
            raise ValueError("rule_changes_snapshot_too_large")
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
