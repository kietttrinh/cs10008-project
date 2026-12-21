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

import os
import time
from pathlib import Path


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
