"""Check the real subscription and process exit together on an elevated Windows VM.

Owner: SV-Client · Task: T-030
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from importlib import import_module
from pathlib import Path

import pytest


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="needs a Windows WMI subscription")
async def test_wmi_observes_and_terminates_its_own_notepad_process() -> None:
    """Use the launched PID so the test leaves other Notepad windows alone."""

    import_module("pythoncom")
    import psutil
    from ogk_agent.platform.windows.process_monitor import WmiProcessMonitor

    monitor = WmiProcessMonitor()
    try:
        await monitor.start()
        assert monitor.healthy()
        worker = monitor._thread
        notepad = Path(os.environ["SystemRoot"]) / "System32" / "notepad.exe"
        child = await asyncio.to_thread(subprocess.Popen, [str(notepad)])
        try:
            async with asyncio.timeout(5):
                async for event in monitor.events():
                    if event.pid == child.pid:
                        break
                else:
                    pytest.fail("The WMI event stream ended before Notepad started")
            assert event.name.lower() == "notepad.exe"
            assert event.create_time == psutil.Process(child.pid).create_time()
            assert await asyncio.to_thread(monitor.terminate, event.pid, event.create_time)
            await asyncio.to_thread(child.wait, timeout=1)
        finally:
            if child.poll() is None:
                child.kill()
                await asyncio.to_thread(child.wait, timeout=5)
    finally:
        await monitor.stop()
    assert not monitor.healthy()
    assert worker is not None and not worker.is_alive()


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows session and token APIs")
async def test_a_started_process_carries_its_session_and_owner() -> None:
    """The session id and the user name are what lets AppGuard tell the child's process from a service."""

    import getpass

    import win32ts
    from ogk_agent.platform.windows.process_monitor import WmiProcessMonitor

    monitor = WmiProcessMonitor()
    await monitor.start()
    child = None
    try:
        notepad = Path(os.environ["SystemRoot"]) / "System32" / "notepad.exe"
        child = await asyncio.to_thread(subprocess.Popen, [str(notepad)])
        async with asyncio.timeout(5):
            async for event in monitor.events():
                if event.pid == child.pid:
                    break
            else:
                pytest.fail("The WMI event stream ended before Notepad started")
        assert event.session_id == win32ts.ProcessIdToSessionId(os.getpid())  # the child shares our session
        assert event.user is not None and event.user.casefold().endswith(getpass.getuser().casefold())
        listed = next(start for start in monitor.running() if start.pid == child.pid)
        assert (listed.session_id, listed.user) == (event.session_id, event.user)
    finally:
        if child is not None:
            child.kill()
            await asyncio.to_thread(child.wait)
        await monitor.stop()
