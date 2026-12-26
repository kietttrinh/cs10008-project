"""Shared helper for atomic file replacement that also works on Windows.

Every file the agent keeps (policy cache, counters, status) is written to a temporary
file in the same folder and then moved over the real name. On POSIX that move cannot
fail because of other readers. On Windows it fails with "access denied" while another
thread or process (a second writer, a reader, an antivirus scan) has the destination
open or is replacing it at that very moment. This was seen on the Windows 10 test
machine with two threads saving at once.

Owner: SV-Client · Task: T-010
"""

from __future__ import annotations

import contextlib
import os
import re
import time
from pathlib import Path
from uuid import uuid4

_TEMP_HEX_RE = re.compile(r"[0-9a-f]{32}")


def replace_with_retry(source: Path, destination: Path, *, attempts: int = 8, pause_s: float = 0.02) -> None:
    """`os.replace`, retried a few times on `PermissionError`.

    The condition clears within milliseconds, so a short retry is the standard remedy.
    The last failure is raised, so a real permission problem (a read-only folder) is
    still reported to the caller.
    """
    for attempt in range(attempts):
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(pause_s * (attempt + 1))


def read_bytes_with_retry(path: Path, *, limit: int, attempts: int = 8, pause_s: float = 0.02) -> bytes:
    """Read at most `limit` + 1 bytes, retrying the same transient Windows "access denied".

    The reader side of `replace_with_retry`: on Windows, opening a file while another
    thread is moving a new copy over it fails for a moment. A missing file is not
    retried (`FileNotFoundError` goes to the caller); the last denial is raised.
    Reading one byte past `limit` lets the caller tell "exactly full" from "too big".

    Owner: SV-Client · Task: T-100
    """
    for attempt in range(attempts):
        try:
            with path.open("rb") as handle:
                return handle.read(limit + 1)
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(pause_s * (attempt + 1))
    raise AssertionError("unreachable")  # pragma: no cover - the loop returns or raises


def _remove_stale_temps(path: Path) -> None:
    """Remove abandoned `<name>.<hex>.tmp` siblings left behind by an earlier crash."""
    prefix = f"{path.name}."
    for item in path.parent.iterdir():
        name = item.name
        if not (name.startswith(prefix) and name.endswith(".tmp")):
            continue
        token = name.removeprefix(prefix).removesuffix(".tmp")
        if _TEMP_HEX_RE.fullmatch(token):
            with contextlib.suppress(OSError):
                item.unlink(missing_ok=True)


def write_bytes_atomic(path: Path, raw: bytes) -> None:
    """Write `raw` to `path` via a sibling temp file, fsync, and retryable replace.

    Removes any abandoned `<name>.<hex>.tmp` siblings of `path` before writing so a file
    left behind after a power cut cannot keep stale data (such as an unbound SID) on disk.

    Owner: SV-Client · Task: T-084
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    _remove_stale_temps(path)
    tmp = path.with_name(f"{path.name}.{uuid4().hex}.tmp")
    try:
        with tmp.open("wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        replace_with_retry(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise
