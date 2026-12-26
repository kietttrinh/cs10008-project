"""Keep two administrators from changing the same installation state at once.

The lock is an exclusive operating-system lock on a file in the service data directory, which
is already restricted to SYSTEM and Administrators. The operating system drops the lock when the
process ends, so a crash cannot leave it stuck. The file is never deleted: two processes must
always lock the same file.

Owner: SV-Client · Task: T-083
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ogk_agent.platform.ports import DohBusyError
from ogk_agent.service.paths import service_data_dir

_LOCK_FILE = "doh.lock"


def _try_lock(descriptor: int) -> None:
    """Take an exclusive lock without waiting; raise `OSError` if another holder has it."""
    if sys.platform == "win32":
        import msvcrt

        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock(descriptor: int) -> None:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(descriptor, fcntl.LOCK_UN)


class FileWriterLock:
    """Hold an exclusive lock on one setup or firewall operation for a `with` block.

    Owner: SV-Client · Task: T-083
    """

    def __init__(self, data_dir: Path | None = None, *, filename: str = _LOCK_FILE) -> None:
        self._data_dir = data_dir  # no file work here: the folder is resolved when the lock is taken
        self._filename = filename

    @contextmanager
    def acquire(self) -> Iterator[None]:
        """Take the lock now or raise `DohBusyError`; release it when the block ends.

        Owner: SV-Client · Task: T-083
        """
        folder = self._data_dir if self._data_dir is not None else service_data_dir()
        folder.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(folder / self._filename, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                _try_lock(descriptor)
            except OSError as exc:  # the system error text can carry a path, so only the fixed code is kept
                raise DohBusyError from exc
            try:
                yield
            finally:
                _unlock(descriptor)
        finally:
            os.close(descriptor)
