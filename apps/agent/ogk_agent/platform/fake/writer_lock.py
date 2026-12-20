"""Hold the writer lock in memory so tests can check contention without a lock file.

Owner: SV-Client · Task: T-083
"""

from collections.abc import Iterator
from contextlib import contextmanager

from ogk_agent.platform.ports import DohBusyError


class FakeWriterLock:
    """Fail fast on a second holder, like the real lock file does.

    Owner: SV-Client · Task: T-083
    """

    def __init__(self) -> None:
        self.held = False
        self.acquisitions = 0

    @contextmanager
    def acquire(self) -> Iterator[None]:
        if self.held:
            raise DohBusyError
        self.held = True
        self.acquisitions += 1
        try:
            yield
        finally:
            self.held = False
