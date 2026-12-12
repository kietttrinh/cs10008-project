"""Shared fixtures for the agent service tests.

Owner: SV-Client · Task: T-089
"""

from collections.abc import Iterator

import pytest
from ogk_agent.service.dev_tray import flush_console_lines


@pytest.fixture(autouse=True)
def drain_dev_tray_console() -> Iterator[None]:
    """Make every queued dev tray line reach stdout before the next test starts.

    The dev tray writes through a helper thread so a paused Windows console cannot block the
    agent. A line queued near the end of one test could otherwise reach stdout during the next
    test and break its exact output check. This fixture is a barrier between tests only: a test
    that wants to read its own queued lines must call `flush_console_lines()` before reading.
    """
    yield
    assert flush_console_lines(), "the dev tray console did not drain within its timeout"
