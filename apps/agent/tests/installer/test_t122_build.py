"""T-122: `installer/build.py` never produces an installer without the tray, with Chromium or without licences.

Every external tool is replaced: no PyInstaller and no Inno Setup run here.

Owner: SV-Client · Task: T-122
"""

import hashlib
import importlib.util
import sys
from collections.abc import Sequence
from pathlib import Path, PureWindowsPath
from types import ModuleType

import pytest

_PATH = Path(__file__).resolve().parents[2] / "installer" / "build.py"
REAL_REPO = Path(__file__).resolve().parents[4]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ogk_installer_build_t122", _PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


build = _load()


class Tools:
    """Stands in for `_run`: records each step and writes the files the real tool would write."""

    def __init__(self, repo: Path) -> None:
        self.repo = repo
        self.steps: list[str] = []
        self.tray_fails = False
        self.tray_files = ("ogk-tray.exe",)
        self.stale_seen = False

    def run(self, args: Sequence[str], *, cwd: Path, what: str) -> None:
        self.steps.append(what)
        tray = self.repo / "dist" / "ogk-tray"
        if what == "freeze the tray":
            self.stale_seen = (tray / "old.dll").exists()
            tray.mkdir(parents=True, exist_ok=True)
            for name in self.tray_files:
                (tray / name).write_bytes(b"x")
            if self.tray_fails:
                raise build.BuildError("freeze the tray failed (CalledProcessError).")
        elif what == "compile the installer":
            (self.repo / "dist" / "OGK-Setup.exe").write_bytes(b"setup")


@pytest.fixture
def tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Tools:
    (tmp_path / "licenses").mkdir()
    for name in build.LICENSE_FILES:
        (tmp_path / "licenses" / name).write_text("text", encoding="utf-8")
    (tmp_path / "LICENSE").write_text("MIT", encoding="utf-8")
    (tmp_path / "dist" / "ogk-tray").mkdir(parents=True)
    (tmp_path / "dist" / "ogk-tray" / "old.dll").write_bytes(b"old")
    fake = Tools(tmp_path)
    monkeypatch.setattr(build, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(build, "require_windows", lambda: None)
    monkeypatch.setattr(build, "find_iscc", lambda *_: PureWindowsPath("C:/ISCC.exe"))
    monkeypatch.setattr(build, "stage_privacy", lambda _repo: None)
    monkeypatch.setattr(build, "render_texts", lambda _repo: None)
    monkeypatch.setattr(build, "_run", fake.run)
    return fake


def test_f6_tray_failure_exits_1(tools: Tools, capsys: pytest.CaptureFixture[str]) -> None:
    tools.tray_fails = True
    assert build.main([]) == 1
    assert "compile the installer" not in tools.steps
    assert not (tools.repo / "dist" / "ogk-tray").exists()  # never leave half a tray for the next build
    assert "freeze the tray failed" in capsys.readouterr().err


def test_f6_skip_tray_exits_0_without_a_tray(tools: Tools) -> None:
    tools.tray_fails = True  # would fail if it were tried
    assert build.main(["--skip-tray"]) == 0
    assert "freeze the tray" not in tools.steps
    assert not (tools.repo / "dist" / "ogk-tray").exists()


def test_f6_old_tray_folder_is_deleted_before_the_freeze(tools: Tools) -> None:
    assert build.main([]) == 0
    assert not tools.stale_seen
    assert (tools.repo / "dist" / "ogk-tray" / "ogk-tray.exe").is_file()


@pytest.mark.parametrize("name", ["Qt6WebEngineCore.dll", "QtWebEngineProcess.exe", "qtwebengine_resources.pak"])
def test_f6_a_tray_with_webengine_is_refused(tools: Tools, capsys: pytest.CaptureFixture[str], name: str) -> None:
    tools.tray_files = ("ogk-tray.exe", name)
    assert build.main([]) == 1
    assert "compile the installer" not in tools.steps
    assert not (tools.repo / "dist" / "ogk-tray").exists()
    assert "uv sync" in capsys.readouterr().err


@pytest.mark.parametrize("missing", ["LICENSE", *(f"licenses/{name}" for name in build.LICENSE_FILES)])
def test_f6_a_missing_licence_stops_before_the_freeze(
    tools: Tools, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    (tools.repo / missing).unlink()
    assert build.main([]) == 1
    assert tools.steps == []
    assert Path(missing).name in capsys.readouterr().err


def test_f6_the_repository_has_every_licence_and_lists_no_other() -> None:
    build.check_licenses(REAL_REPO)
    assert {path.name for path in (REAL_REPO / "licenses").iterdir()} == set(build.LICENSE_FILES)


def test_f6_checksum_file_matches_the_installer(tools: Tools) -> None:
    assert build.main([]) == 0
    text = (tools.repo / "dist" / "OGK-Setup.exe.sha256").read_bytes()
    assert text == f"{hashlib.sha256(b'setup').hexdigest()}  OGK-Setup.exe\n".encode()


def test_f6_a_failed_build_leaves_no_old_installer(tools: Tools) -> None:
    """The release step uploads by name, so a stale file must not look like a new build."""
    for name in ("OGK-Setup.exe", "OGK-Setup.exe.sha256"):
        (tools.repo / "dist" / name).write_bytes(b"old")
    tools.tray_fails = True
    assert build.main([]) == 1
    assert not list((tools.repo / "dist").glob("OGK-Setup.exe*"))
