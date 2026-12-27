"""T-060: the pure parts of `installer/build.py` (argument building, ISCC discovery, refusal off Windows).

The build itself needs Windows, PyInstaller and Inno Setup, so it is verified on the Windows VM. Here only the
decisions that can be wrong without any tool installed are tested.
"""

import ast
import importlib.util
import sys
from pathlib import Path, PureWindowsPath
from types import ModuleType

import pytest
from ogk_agent.service import resources

_PATH = Path(__file__).resolve().parents[2] / "installer" / "build.py"
REPO = Path("/repo")


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ogk_installer_build", _PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look the module up by name
    spec.loader.exec_module(module)
    return module


build = _load()


def _pairs(args: list[str], flag: str) -> list[str]:
    return [args[index + 1] for index, value in enumerate(args) if value == flag]


def test_t060_service_args_include_the_frozen_runtime_needs() -> None:
    args = build.service_pyinstaller_args(REPO)

    assert args[:3] == ["--noconfirm", "--onedir", "--name"]
    assert "ogk-service" in args
    assert "win32timezone" in _pairs(args, "--hidden-import")
    assert "tzdata" in _pairs(args, "--hidden-import")
    assert {"babel", "tzdata"} <= set(_pairs(args, "--collect-data"))
    assert "ogk-agent" in _pairs(args, "--copy-metadata")
    assert args[-1].replace("\\", "/").endswith("apps/agent/ogk_agent/service/__main__.py")
    assert "--windowed" not in args  # the service needs a console-less but plain exe; no GUI subsystem flag


def test_t060_service_data_files_land_where_the_code_looks() -> None:
    args = build.service_pyinstaller_args(REPO)
    data = _pairs(args, "--add-data")
    destinations = {entry.rsplit(";", 1)[1] for entry in data}

    # resources.py looks in <bundle>/<BUNDLED_DATA_DIR>/ ; ogk_core.i18n looks in <bundle>/ogk_core/locales.
    assert resources.BUNDLED_DATA_DIR in destinations
    assert "ogk_core/locales" in destinations
    sources = [entry.rsplit(";", 1)[0].replace("\\", "/") for entry in data]
    assert any(source.endswith("data/doh_endpoints.csv") for source in sources)
    assert any(source.endswith("data/nt6_allowlist.json") for source in sources)
    assert any(source.endswith("data/public_suffix_snapshot.dat") for source in sources)  # T-103 domain_query
    assert any(source.endswith("ogk_core/locales") for source in sources)


def test_t060_tray_args_use_the_as_invoker_manifest() -> None:
    args = build.tray_pyinstaller_args(REPO)

    assert "--windowed" in args
    assert "ogk-tray" in args
    manifest = Path(_pairs(args, "--manifest")[0].replace("\\", "/"))
    assert "--uac-admin" not in args
    assert manifest.name == "ogk-tray.manifest"
    assert "asInvoker" in (_PATH.parent / manifest.name).read_text(encoding="utf-8")
    assert "ogk_core/locales" in {entry.rsplit(";", 1)[1] for entry in _pairs(args, "--add-data")}
    assert "tray/assets" in {entry.rsplit(";", 1)[1] for entry in _pairs(args, "--add-data")}


def test_t060_iscc_is_found_by_flag_then_environment_then_default() -> None:
    exists = {r"C:\flag\ISCC.exe", r"C:\env\ISCC.exe", r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"}

    def is_file(path: PureWindowsPath) -> bool:
        return str(path) in exists

    environ = {"ISCC": r"C:\env\ISCC.exe", "ProgramFiles(x86)": r"C:\Program Files (x86)"}
    assert str(build.find_iscc(r"C:\flag\ISCC.exe", environ, is_file)) == r"C:\flag\ISCC.exe"
    assert str(build.find_iscc(None, environ, is_file)) == r"C:\env\ISCC.exe"
    assert str(build.find_iscc(None, {"ProgramFiles(x86)": r"C:\Program Files (x86)"}, is_file)) == (
        r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
    )


def test_t116_iscc_is_found_in_a_per_user_install_after_program_files() -> None:
    per_user = r"C:\Users\dev\AppData\Local\Programs\Inno Setup 6\ISCC.exe"
    machine = r"C:\Program Files\Inno Setup 6\ISCC.exe"
    environ = {
        "ProgramFiles(x86)": r"C:\Program Files (x86)",
        "ProgramFiles": r"C:\Program Files",
        "LOCALAPPDATA": r"C:\Users\dev\AppData\Local",
    }

    assert str(build.find_iscc(None, environ, lambda path: str(path) == per_user)) == per_user
    assert str(build.find_iscc(None, environ, lambda path: str(path) in {per_user, machine})) == machine


def test_t116_build_checks_for_the_rtf_agreement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = tmp_path / "build" / "installer"
    out.mkdir(parents=True)
    (out / "messages.iss").write_text("", encoding="utf-8")
    monkeypatch.setattr(build, "_run", lambda *_args, **_kwargs: None)

    with pytest.raises(build.BuildError, match=r"consent_vi\.rtf"):
        build.render_texts(tmp_path)
    for locale in ("vi", "en"):
        (out / f"consent_{locale}.rtf").write_text("", encoding="utf-8")
    build.render_texts(tmp_path)


def test_t060_iscc_missing_names_the_minimum_version() -> None:
    with pytest.raises(build.BuildError, match=r"6\.4"):
        build.find_iscc(None, {}, lambda _path: False)


def test_t060_iscc_args_pass_the_folders_as_defines() -> None:
    args = build.iscc_args(PureWindowsPath(r"C:\Inno\ISCC.exe"), PureWindowsPath(r"C:\repo"))
    text = " ".join(args)

    assert args[0] == r"C:\Inno\ISCC.exe"
    assert "/DBuildDir=" in text
    assert "/DDistDir=" in text
    assert args[-1].endswith("ogk.iss")
    assert any(arg.startswith("/FOGK-Setup") for arg in args)


def test_t060_build_refuses_to_run_off_windows() -> None:
    with pytest.raises(build.BuildError, match="Windows"):
        build.require_windows("darwin")
    build.require_windows("win32")  # no error


def test_t060_main_refuses_off_windows_with_a_clear_message(capsys: pytest.CaptureFixture[str]) -> None:
    if sys.platform == "win32":
        pytest.skip("this checks the refusal on other systems")
    assert build.main([]) == 2
    assert "Windows" in capsys.readouterr().err


def test_t060_privacy_texts_are_staged_beside_the_exe(tmp_path: Path) -> None:
    (tmp_path / "docs" / "en").mkdir(parents=True)
    (tmp_path / "PRIVACY.md").write_text("vi", encoding="utf-8")
    (tmp_path / "docs" / "en" / "PRIVACY.md").write_text("en", encoding="utf-8")
    (tmp_path / "dist" / "ogk-service").mkdir(parents=True)

    build.stage_privacy(tmp_path)

    assert (tmp_path / "dist" / "ogk-service" / "PRIVACY.md").read_text(encoding="utf-8") == "vi"
    assert (tmp_path / "dist" / "ogk-service" / "docs" / "en" / "PRIVACY.md").read_text(encoding="utf-8") == "en"


def test_t060_build_data_folder_name_matches_the_service() -> None:
    assert build.BUNDLED_DATA_DIR == resources.BUNDLED_DATA_DIR


# Modules that the frozen service deliberately keeps OUT of its import graph (development stand-ins).
_INTENTIONALLY_NOT_FROZEN = ("ogk_agent.service.dev_tray", "devkit.")


def _dynamic_module_names(*roots: Path) -> set[str]:
    """Collect string-literal module names that code loads by name: `_mod("x")` and `import_module("x")`.

    PyInstaller finds modules by reading `import` statements, so a name that only appears inside a string is
    invisible to it and must be listed with `--hidden-import`.
    """
    found: set[str] = set()
    for root in roots:
        for source in root.rglob("*.py"):
            for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
                if not isinstance(node, ast.Call) or not node.args:
                    continue
                func = node.func
                called = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                first = node.args[0]
                if called in ("_mod", "import_module") and isinstance(first, ast.Constant):
                    if isinstance(first.value, str):
                        found.add(first.value)
    return {name for name in found if not name.startswith(_INTENTIONALLY_NOT_FROZEN)}


def test_t060_service_hidden_imports_cover_every_module_loaded_by_name() -> None:
    """Review round 2, item 1: `WindowsSetupHost._mod("win32net")` is invisible to PyInstaller's import scan."""
    agent_root = Path(__file__).resolve().parents[2]
    names = _dynamic_module_names(agent_root / "ogk_agent")

    assert {"win32net", "win32netcon", "ntsecuritycon"} <= names  # the scan really sees the setup host
    hidden = set(_pairs(build.service_pyinstaller_args(REPO), "--hidden-import"))
    assert names <= hidden, f"missing --hidden-import for {sorted(names - hidden)}"


def test_t060_tray_hidden_imports_cover_every_module_the_tray_loads_by_name() -> None:
    agent_root = Path(__file__).resolve().parents[2]
    names = _dynamic_module_names(agent_root / "tray")

    hidden = set(_pairs(build.tray_pyinstaller_args(REPO), "--hidden-import"))
    assert names <= hidden, f"missing --hidden-import for {sorted(names - hidden)}"
