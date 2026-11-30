"""Owner: SV-Client — F4.6 (`python -m ogk_agent.service` entry point, T-013).

The Windows half (`servicemanager`, `HandleCommandLine`) is replaced by
`FakeServiceEntry`, so the dispatch rules are tested on any OS.
"""

from __future__ import annotations

import _thread
import io
import json
import sys
import threading
from collections.abc import Callable
from pathlib import Path

import ogk_core.i18n
import pytest
from ogk_agent.platform.fake.clock import FakeClock
from ogk_agent.platform.fake.service_entry import FakeServiceEntry
from ogk_agent.service.__main__ import main
from ogk_agent.service.agent import build_agent
from ogk_agent.service.console import run_console
from ogk_agent.service.identity import SERVICE_NAME, safe_service_texts, service_texts
from ogk_agent.service.paths import service_data_dir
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


@pytest.mark.parametrize("command", ["start", "stop", "restart"])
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


@pytest.mark.parametrize("error", [FileNotFoundError, OSError, ValueError])
def test_f4_6_safe_service_texts_fall_back_when_the_catalog_is_missing(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    # A frozen build without the locale data must still reach the SCM: the class
    # attributes are read at import, before the service can report anything.
    def broken(*args: object, **kwargs: object) -> None:
        raise error("C:\\Program Files\\OGK\\locales\\vi.json")

    monkeypatch.setattr(ogk_core.i18n, "Translator", broken)
    assert safe_service_texts({}) == ("OGK computer-time service", "Applies the rules set by the parents.")


def test_f4_6_safe_service_texts_use_the_catalog_when_present() -> None:
    assert safe_service_texts({"OGK_INSTALL_LANG": "en"}) == service_texts({"OGK_INSTALL_LANG": "en"})


# --------------------------------------------------------------------------- install/remove and debug


def _no_entry() -> FakeServiceEntry:
    raise AssertionError("the Windows entry must not be loaded")


@pytest.mark.parametrize("command", ["install", "remove"])
def test_f4_6_install_and_remove_point_to_the_dev_scripts(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    # pywin32's own install registers pythonservice.exe, which fails (error 1053)
    # inside a uv virtual environment; the scripts register python.exe instead.
    assert main(["ogk-service", command], platform="win32", load_entry=_no_entry) == 2
    err = capsys.readouterr().err
    assert "Install-OgkService.ps1" in err and "Remove-OgkService.ps1" in err


@pytest.mark.parametrize("platform", ["win32", "darwin", "linux"])
def test_f4_6_debug_runs_in_the_console_on_any_os(platform: str) -> None:
    calls: list[str] = []

    def fake_debug() -> int:
        calls.append("debug")
        return 7

    assert main(["ogk-service", "debug"], platform=platform, load_entry=_no_entry, run_debug=fake_debug) == 7
    assert calls == ["debug"]


class SelfStoppingAgent:
    """Launches, then ends on its own (as if it crashed cleanly)."""

    def __init__(self) -> None:
        self.launched = threading.Event()

    async def run(self) -> None:
        self.launched.set()

    def request_stop(self) -> None:
        return None

    def shutdown_budget(self) -> float:
        return 5.0


def test_f4_6_console_debug_reports_an_agent_that_stops_itself_as_failed() -> None:
    out = io.StringIO()
    assert run_console(SelfStoppingAgent, out=out, wait_slice=0.01) == 1
    lines = out.getvalue().splitlines()
    assert "state=running checkpoint=0 exit_code=0" in lines
    assert "error=agent_failed:agent_ended" in lines
    assert lines[-2:] == ["state=stopped checkpoint=0 exit_code=1", "info=service_stopped"]


def test_f4_6_console_debug_stops_cleanly_on_ctrl_c(tmp_path: Path) -> None:
    agent = build_agent(data_dir=tmp_path, clock=FakeClock())

    def press_ctrl_c() -> None:
        if agent.launched.wait(5.0):
            _thread.interrupt_main()  # what Ctrl+C does to the main thread

    presser = threading.Thread(target=press_ctrl_c, name="test-ctrl-c")
    presser.start()
    out = io.StringIO()
    code = run_console(lambda: agent, out=out, wait_slice=0.01)
    presser.join(5.0)
    assert code == 0
    lines = out.getvalue().splitlines()
    assert "info=ctrl_c" in lines
    assert lines[-2:] == ["state=stopped checkpoint=0 exit_code=0", "info=service_stopped"]
    for line in lines:  # codes only: "key=value" with no paths or other data
        assert str(tmp_path) not in line and line.split("=")[0] in {"state", "info", "error"}


def test_f4_6_service_data_dir_is_programdata_on_windows(tmp_path: Path) -> None:
    folder = service_data_dir(platform="win32", environ={"PROGRAMDATA": str(tmp_path)})
    assert folder == tmp_path / "OGK"
    assert folder.is_dir()


def test_f4_6_service_data_dir_is_a_temp_folder_elsewhere(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    folder = service_data_dir(platform="darwin", environ={})
    assert folder == tmp_path / "ogk-debug"
    assert folder.is_dir()


def test_f4_6_safe_service_texts_survive_a_missing_i18n_stack(monkeypatch: pytest.MonkeyPatch) -> None:
    # A frozen build may lack Babel itself: then even IMPORTING the translator fails.
    # That must happen inside safe_service_texts(), not when identity is imported.
    monkeypatch.setitem(sys.modules, "ogk_core.i18n", None)  # "import ogk_core.i18n" now raises
    assert safe_service_texts({}) == ("OGK computer-time service", "Applies the rules set by the parents.")


def test_debug_dev_tray_dispatches_to_opted_in_console(monkeypatch: pytest.MonkeyPatch) -> None:
    import ogk_agent.service.agent as agent_module
    import ogk_agent.service.console as console

    calls: list[bool] = []

    def build(*, dev_tray: bool = False) -> SelfStoppingAgent:
        calls.append(dev_tray)
        return SelfStoppingAgent()

    def fake_console(factory: Callable[[], SelfStoppingAgent]) -> int:
        assert isinstance(factory(), SelfStoppingAgent)
        return 7

    monkeypatch.setattr(agent_module, "build_production_agent", build)
    monkeypatch.setattr(console, "run_console", fake_console)
    assert main(["ogk-service", "debug", "--dev-tray"], platform="win32", load_entry=_no_entry) == 7
    assert calls == [True]


@pytest.mark.parametrize("args", [["--dev-tray"], ["status", "--dev-tray"], ["start", "--dev-tray"]])
def test_dev_tray_flag_is_refused_outside_debug(
    args: list[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["ogk-service", *args], platform="win32", load_entry=_no_entry) == 2
    assert "debug" in capsys.readouterr().err


def test_dev_tray_flag_exits_with_code_two_in_a_process() -> None:
    import subprocess

    result = subprocess.run(
        [sys.executable, "-m", "ogk_agent.service", "status", "--dev-tray"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "--dev-tray" in result.stderr


def test_dev_tray_is_refused_in_a_frozen_service(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert main(["ogk-service", "debug", "--dev-tray"], platform="win32", load_entry=_no_entry) == 2
    assert "--dev-tray" in capsys.readouterr().err


def test_dev_tray_is_refused_outside_a_source_checkout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from ogk_agent.service import console, resources

    monkeypatch.setattr(console, "run_console", lambda _factory: pytest.fail("debug should not start"))

    monkeypatch.setattr(resources, "__file__", str(tmp_path / "ogk_agent" / "service" / "resources.py"))
    assert main(["ogk-service", "debug", "--dev-tray"], platform="win32", load_entry=_no_entry) == 2
    assert "--dev-tray" in capsys.readouterr().err
