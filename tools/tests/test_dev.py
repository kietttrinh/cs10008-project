"""``tools/dev.py``: a long file list never makes a command line Windows refuses (WinError 206).

Owner: SV-Server · Task: T-114
"""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

DEV = Path(__file__).resolve().parents[1] / "dev.py"
WINDOWS_LIMIT = 32_767  # CreateProcess, the whole command line
FILES = [f"apps/server/tests/api/test_{i:05}.py" for i in range(3_000)]


@pytest.fixture
def dev() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ogk_dev", DEV)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("bad_call", [None, 0, 1])
def test_run_on_files_scans_every_file_in_short_commands(
    dev: ModuleType, monkeypatch: pytest.MonkeyPatch, bad_call: int | None
) -> None:
    calls: list[list[str]] = []

    def call(cmd: list[str], **_: object) -> int:
        calls.append(cmd)
        return -9 if len(calls) - 1 == bad_call else 0

    monkeypatch.setattr(dev.subprocess, "call", call)
    assert dev.run_on_files("guard", ["python", "scan.py"], FILES) is (bad_call is None)
    assert [f for cmd in calls for f in cmd[2:]] == FILES  # all of them, even after a failing batch
    assert all(cmd[:2] == ["python", "scan.py"] for cmd in calls)
    assert all(len(subprocess.list2cmdline(cmd)) < WINDOWS_LIMIT for cmd in calls)
    assert dev.results == [("guard", "OK" if bad_call is None else "FAIL (-9)")]  # one line in the summary
