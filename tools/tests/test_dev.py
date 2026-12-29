"""``tools/dev.py``: a long file list never makes a command line Windows refuses (WinError 206); what ``setup`` installs.

Owner: SV-Server · Task: T-114, T-124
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


@pytest.mark.parametrize(
    ("argv", "ci", "tray"),
    [(["setup"], None, False), (["setup", "--tray"], None, True), (["setup"], "true", True)],
)
def test_f6_setup_installs_qt_in_ci_or_when_asked(
    dev: ModuleType, monkeypatch: pytest.MonkeyPatch, argv: list[str], ci: str | None, tray: bool
) -> None:
    """T-124: CI runs the tray tests; a developer does not download Qt unless they want it."""
    calls: list[list[str]] = []
    monkeypatch.setattr(dev.subprocess, "call", lambda cmd, **_: calls.append(cmd) or 0)
    monkeypatch.setattr(dev, "UV", "uv")
    monkeypatch.setattr(dev.sys, "argv", ["dev.py", *argv])
    if ci is None:
        monkeypatch.delenv("CI", raising=False)
    else:
        monkeypatch.setenv("CI", ci)
    assert dev.main() == 0
    sync = next(cmd for cmd in calls if cmd[1] == "sync")
    assert sync == ["uv", "sync", "--all-packages", "--dev", *(["--extra", "tray"] if tray else [])]
