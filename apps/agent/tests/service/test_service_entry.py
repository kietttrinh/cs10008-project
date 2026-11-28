"""Owner: SV-Client — F4.6 (`python -m ogk_agent.service` entry point, T-013).

The Windows half (`servicemanager`, `HandleCommandLine`) is replaced by
`FakeServiceEntry`, so the dispatch rules are tested on any OS.
"""

from __future__ import annotations

import json
import sys

import pytest
from ogk_agent.platform.fake.service_entry import FakeServiceEntry
from ogk_agent.service.__main__ import main
from ogk_agent.service.identity import SERVICE_NAME, service_texts
from ogk_core.i18n.translator import LOCALES_DIR


def test_f4_6_entry_refuses_to_run_outside_windows(capsys: pytest.CaptureFixture[str]) -> None:
    loaded: list[str] = []

    def loader() -> FakeServiceEntry:
        loaded.append("windows module imported")
        return FakeServiceEntry()

    assert main(["ogk-service", "install"], platform="darwin", load_entry=loader) == 2
    assert "Windows" in capsys.readouterr().err
    assert loaded == []  # the Windows-only module is never imported elsewhere


@pytest.mark.skipif(sys.platform == "win32", reason="checks the real non-Windows default")
def test_f4_6_entry_default_platform_on_this_machine_exits_2() -> None:
    assert main(["ogk-service"]) == 2


def test_f4_6_entry_without_arguments_hands_over_to_the_scm() -> None:
    entry = FakeServiceEntry()
    assert main(["ogk-service"], platform="win32", load_entry=lambda: entry) == 0
    assert entry.calls == [("run_under_scm",)]


@pytest.mark.parametrize("command", ["install", "remove", "start", "stop", "debug"])
def test_f4_6_entry_with_arguments_runs_the_standard_command_line(command: str) -> None:
    entry = FakeServiceEntry(command_line_result=7)
    argv = ["ogk-service", command]
    assert main(argv, platform="win32", load_entry=lambda: entry) == 7
    # argv[0] stays in: pywin32 skips it itself and uses it to locate the program
    assert entry.calls == [("handle_command_line", ("ogk-service", command))]


def test_f4_6_entry_reads_sys_argv_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    entry = FakeServiceEntry()
    monkeypatch.setattr(sys, "argv", ["ogk-service", "stop"])
    assert main(platform="win32", load_entry=lambda: entry) == 0
    assert entry.calls == [("handle_command_line", ("ogk-service", "stop"))]


# --------------------------------------------------------------------------- service identity


def _catalog(locale: str) -> dict[str, object]:
    return json.loads((LOCALES_DIR / f"{locale}.json").read_text("utf-8"))


@pytest.mark.parametrize(
    ("environ", "locale"),
    [
        ({}, "vi"),
        ({"OGK_INSTALL_LANG": "vi"}, "vi"),
        ({"OGK_INSTALL_LANG": "en"}, "en"),
        ({"OGK_INSTALL_LANG": "fr"}, "vi"),
    ],
)
def test_f4_6_service_texts_come_from_the_catalog_in_the_install_language(environ: dict[str, str], locale: str) -> None:
    # NT1: the name in services.msc says plainly what the service does, in the
    # language chosen at install time (default Vietnamese).
    name, description = service_texts(environ)
    catalog = _catalog(locale)
    assert name == catalog["service.display_name"]
    assert description == catalog["service.description"]
    assert name.startswith("OGK")
    assert SERVICE_NAME == "OGKService"
