"""Keep the child's requests on disk until the parent has answered and the tray has been told (NT3).

Why a file of its own: an event in the outbox has no life after it is sent, but a request has
one (queued, sent, decided) and must survive a service restart or a power cut. So the child
never has to ask twice, and a decision that arrives while nobody is looking is not lost.

The file is small (at most 20 entries) and is replaced as a whole through a temporary file,
the same way as the other state files. A damaged file is moved aside and the service starts
empty: losing a few pending requests is better than refusing to start.

Owner: SV-Client · Task: T-100
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

import structlog
from ogk_core.protocol.ipc import RequestReason
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator

from ogk_agent.store.atomic import read_bytes_with_retry, replace_with_retry

log = structlog.get_logger()

REQUESTS_FILENAME = "requests.json"
MAX_ENTRIES = 20
# 20 entries of about 700 bytes each fit in a few kilobytes; anything near this is not our file.
MAX_FILE_BYTES = 64 * 1024
KEEP_QUARANTINED = 3
_VERSION = 1
_UUID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"

RequestState = Literal["queued", "sent", "decided"]


class StoredRequest(BaseModel):
    """One request and what became of it. Replaced, never edited in place.

    `created_at`, `decided_at` and `offered_at` are trusted time, so a reboot or a clock change
    cannot stretch the 30 minute "never reached the server" limit. `offered_at` is the moment a
    terminal answer was first handed to a connected tray; it starts the 10 minute replay window.

    Owner: SV-Client · Task: T-100
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    eid: Annotated[str, Field(pattern=_UUID)]
    child_id: Annotated[str, Field(pattern=_UUID)]
    kind: Literal["more_time", "wrong_block"]
    subject: str = Field(default="", max_length=253)
    minutes: int = Field(default=0, ge=0, le=120)
    reason: RequestReason | None = None
    state: RequestState
    created_at: AwareDatetime
    decision: Literal["approved", "rejected"] | None = None
    decision_minutes: int | None = Field(default=None, ge=0, le=1440)
    reason_code: str = Field(default="", max_length=64)
    decided_at: AwareDatetime | None = None
    offered_at: AwareDatetime | None = None
    # True when a timestamp was taken before the server had set the clock; the service re-stamps
    # it when trusted time first arrives (a PC clock that was wrong must not age a request).
    time_untrusted: bool = False

    @model_validator(mode="after")
    def _decision_matches_state(self) -> StoredRequest:
        decided = self.state == "decided"
        if decided != (self.decision is not None) or decided != (self.decided_at is not None):
            raise ValueError("decision fields must be set exactly when the state is decided")
        return self


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: Literal[1]
    requests: list[StoredRequest] = Field(max_length=MAX_ENTRIES)


class RequestStore:
    """Read and replace `requests.json`. Synchronous: callers run it in a worker thread.

    Owner: SV-Client · Task: T-100
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self.health_code = "ok"

    def load(self) -> list[StoredRequest]:
        """The stored requests; empty after a first run or after a damaged file was moved aside."""
        try:
            raw = read_bytes_with_retry(self._path, limit=MAX_FILE_BYTES)
        except FileNotFoundError:
            return []
        try:
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError("too_big")
            return list(_Document.model_validate_json(raw).requests)
        except (ValueError, ValidationError):  # pydantic's ValidationError is a ValueError
            self._quarantine()
            return []

    def save(self, requests: list[StoredRequest]) -> None:
        """Replace the file as a whole. Raises ValueError over the limit, OSError on a write fault."""
        if len(requests) > MAX_ENTRIES:
            raise ValueError("too_many_requests")
        document = _Document(v=_VERSION, requests=requests)
        payload = document.model_dump_json().encode("utf-8")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix=f".{self._path.name}-", suffix=".tmp", dir=self._path.parent)
        temp_path = Path(name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            replace_with_retry(temp_path, self._path)
        finally:
            temp_path.unlink(missing_ok=True)

    def clear_damaged_copies(self) -> None:
        """Delete the copies kept for diagnosis: they can still hold a child's requests (`purge`).

        Owner: SV-Client · Task: T-100
        """
        for pattern in (f"{self._path.name}.corrupt-*", f".{self._path.name}-*.tmp"):  # and half-written saves
            for spare in self._path.parent.glob(pattern):
                spare.unlink(missing_ok=True)

    def _quarantine(self) -> None:
        """Move the damaged file aside (kept for diagnosis) and forget the oldest spare copies."""
        self.health_code = "requests_corrupt_recovered"
        log.warning("requests_store_damaged")
        target = self._path.with_name(f"{self._path.name}.corrupt-{uuid4().hex}")
        with contextlib.suppress(OSError):
            self._path.replace(target)
        spares = sorted(self._path.parent.glob(f"{self._path.name}.corrupt-*"), key=_modified)
        for old in spares[:-KEEP_QUARANTINED]:
            old.unlink(missing_ok=True)


def _modified(path: Path) -> float:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return 0.0
