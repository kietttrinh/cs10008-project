"""The real Windows handle calls, on a Windows 10/11 machine (marker `windows`).

These tests need no administrator rights: they only touch processes the test starts itself.
Run: `uv run pytest apps/agent/tests/platform/test_process_handles_windows.py -m windows`.

Owner: SV-Client · Task: T-030 (review item S7)
"""

from __future__ import annotations

import subprocess
import sys
import time

import pytest

pytestmark = [pytest.mark.windows, pytest.mark.skipif(sys.platform != "win32", reason="needs Windows handles")]


def _sleeper() -> subprocess.Popen[bytes]:
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])


def test_creation_time_read_from_a_handle_matches_psutil_within_a_millisecond() -> None:
    """Checks what type GetProcessTimes returns and that the conversion is right."""
    import os

    import psutil
    from ogk_agent.platform.windows.process_handles import Win32ProcessHandleApi

    api = Win32ProcessHandleApi()
    handle = api.open(os.getpid())
    try:
        assert abs(api.creation_time(handle) - psutil.Process().create_time()) < 0.001
    finally:
        api.close(handle)


def test_a_real_child_is_ended_only_with_its_own_creation_time() -> None:
    import psutil
    from ogk_agent.platform.windows.process_handles import Win32ProcessHandleApi, terminate_by_handle

    child = _sleeper()
    try:
        created = psutil.Process(child.pid).create_time()
        api = Win32ProcessHandleApi()
        assert not terminate_by_handle(api, child.pid, created - 1.0)  # wrong identity: refused
        assert child.poll() is None
        assert terminate_by_handle(api, child.pid, created)
        deadline = time.monotonic() + 5
        while child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert child.poll() == 1  # the exit code TerminateProcess was given
    finally:
        if child.poll() is None:
            child.kill()
        child.wait()


def test_a_pid_that_does_not_exist_is_refused() -> None:
    from ogk_agent.platform.windows.process_handles import Win32ProcessHandleApi, terminate_by_handle

    assert not terminate_by_handle(Win32ProcessHandleApi(), 0x7FFFFFF0, 1.0)
