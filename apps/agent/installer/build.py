"""Build the OGK installer on Windows: freeze the service and tray, render the texts, run Inno Setup.

Run it on a Windows machine, from the repository root, after
`uv sync --locked --all-packages --extra build --extra tray`:

    uv run --no-sync python apps\\agent\\installer\\build.py [--iscc C:\\path\\to\\ISCC.exe] [--skip-tray]

Steps (each one only starts when the one before it worked):
  1. PyInstaller `onedir` build of `ogk-service`          -> dist\\ogk-service\\ogk-service.exe
  2. PRIVACY.md (Vietnamese) and docs\\en\\PRIVACY.md copied beside the exe
  3. PyInstaller build of the tray `ogk-tray`              -> dist\\ogk-tray\\ogk-tray.exe
  4. `ogk-service.exe setup texts`                         -> build\\installer\\{consent_*.rtf, messages.iss}
  5. Inno Setup 6.4 or newer (`ISCC.exe`) on ogk.iss       -> dist\\OGK-Setup.exe
  6. SHA-256 of the installer                              -> dist\\OGK-Setup.exe.sha256

A tray that does not build fails the whole build: without its icon OGK enforces nothing (NT1). Only `--skip-tray`
builds an installer without it. The licence files are checked before the first step.

Why Python and not a script: the same file is unit-tested on any OS for its decisions (arguments, tool
lookup, the refusal off Windows), and the build is reproducible because `uv.lock` pins every input.

Owner: SV-Client · Task: T-060, T-116, T-122, T-129
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path, PurePath, PureWindowsPath

SERVICE_NAME = "ogk-service"
TRAY_NAME = "ogk-tray"
# Without these the tray cannot start, and OGK then enforces nothing (NT1).
TRAY_FILES = (
    "QtCore.pyd",
    "Qt6Core.dll",
    "Qt6Gui.dll",
    "Qt6Widgets.dll",
    "pyside6.abi3.dll",
    "shiboken6.abi3.dll",
    "qwindows.dll",  # the platform plugin: no window opens without it
)
QT_REPAIR = (
    "Run `uv sync --locked --all-packages --extra build --extra tray --reinstall-package pyside6-essentials "
    "--reinstall-package shiboken6`, then build again."
)
INSTALLER_DIR = Path(__file__).resolve().parent
REPO_ROOT = INSTALLER_DIR.parents[2]
# `--add-data` joins source and destination with ";" on Windows, the only system this build runs on.
_SEP = ";"
# The sub-folder of the bundle that `ogk_agent.service.resources` searches (its BUNDLED_DATA_DIR constant).
# Repeated here, not imported, so this script has no dependency on the agent package; a unit test compares both.
BUNDLED_DATA_DIR = "data"
# Modules that `WindowsSetupHost` loads by NAME (`self._mod("win32net")`). PyInstaller only follows `import`
# statements, so without `--hidden-import` they are missing from the frozen exe and `setup preflight` fails there.
# A unit test scans the source for such names and checks that every one is listed here.
DYNAMIC_HIDDEN_IMPORTS = (
    "ntsecuritycon",
    "pywintypes",
    "win32api",
    "win32con",
    "win32event",
    "win32net",
    "win32netcon",
    "win32security",
    "win32service",
    "winreg",
)
# What `ogk.iss` puts in {app}\\licenses, besides OGK's own LICENSE. A unit test compares it with the folder.
LICENSE_FILES = (
    "Apache-2.0.txt",
    "GPL-3.0.txt",
    "LGPL-3.0.txt",
    "MPL-2.0.txt",
    "PyInstaller-COPYING.txt",
    "THIRD_PARTY_LICENSES.txt",
)
MIN_INNO = "6.4"
ISCC_ENV = "ISCC"


class BuildError(RuntimeError):
    """A build step cannot run or failed; the message says what to do."""


def require_windows(platform: str = sys.platform) -> None:
    """Refuse on other systems: pywin32, the service and Inno Setup only exist on Windows."""
    if platform != "win32":
        raise BuildError("The installer build runs on Windows only (PyInstaller does not cross-compile).")


def _data_arg(source: PurePath, destination: str) -> list[str]:
    return ["--add-data", f"{source}{_SEP}{destination}"]


def service_pyinstaller_args(repo: PurePath) -> list[str]:
    """PyInstaller arguments for the service.

    Why each option: `win32timezone` is imported by pywin32 at run time, so PyInstaller cannot see it, and the
    setup host's pywin32 modules are loaded by name (`DYNAMIC_HIDDEN_IMPORTS`);
    `tzdata` and Babel carry data files that Windows does not provide (no system time-zone database, no
    CLDR locale data); the package metadata is read by `importlib.metadata.version("ogk-agent")`; the data
    files and the locale catalogs go where `resources.py` and `ogk_core.i18n` look for them.
    """
    args = ["--noconfirm", "--onedir", "--name", SERVICE_NAME]
    for hidden in ("win32timezone", "tzdata", *DYNAMIC_HIDDEN_IMPORTS):
        args += ["--hidden-import", hidden]
    for package in ("babel", "tzdata"):
        args += ["--collect-data", package]
    args += ["--copy-metadata", "ogk-agent", "--copy-metadata", "ogk-core"]
    for name in ("doh_endpoints.csv", "nt6_allowlist.json", "public_suffix_snapshot.dat"):
        args += _data_arg(repo / "data" / name, BUNDLED_DATA_DIR)
    args += _data_arg(repo / "packages" / "ogk_core" / "ogk_core" / "locales", "ogk_core/locales")
    # The source folders, so the build also works when the editable install is not on the import path.
    args += ["--paths", str(repo / "apps" / "agent"), "--paths", str(repo / "packages" / "ogk_core")]
    args.append(str(repo / "apps" / "agent" / "ogk_agent" / "service" / "__main__.py"))
    return args


def tray_pyinstaller_args(repo: PurePath) -> list[str]:
    """PyInstaller arguments for the tray: windowed, no elevation (`asInvoker` manifest), catalogs and logo."""
    args = ["--noconfirm", "--onedir", "--windowed", "--name", TRAY_NAME]
    args += ["--manifest", str(INSTALLER_DIR / "ogk-tray.manifest")]
    args += ["--collect-data", "babel"]
    args += _data_arg(repo / "packages" / "ogk_core" / "ogk_core" / "locales", "ogk_core/locales")
    args += _data_arg(repo / "apps" / "agent" / "tray" / "assets", "tray/assets")
    args += ["--paths", str(repo / "apps" / "agent"), "--paths", str(repo / "packages" / "ogk_core")]
    args.append(str(repo / "apps" / "agent" / "tray" / "__main__.py"))
    return args


def find_iscc(
    explicit: str | None,
    environ: Mapping[str, str],
    is_file: Callable[[PureWindowsPath], bool],
) -> PureWindowsPath:
    """Find Inno Setup's command-line compiler: the flag, then the ISCC variable, then the default folders.

    The per-user folder comes last: it is where winget installs Inno Setup without administrator rights.

    Owner: SV-Client · Task: T-116
    """
    candidates: list[PureWindowsPath] = []
    for given in (explicit, environ.get(ISCC_ENV)):
        if given:
            candidates.append(PureWindowsPath(given))
    for variable in ("ProgramFiles(x86)", "ProgramFiles"):
        if environ.get(variable):
            candidates.append(PureWindowsPath(environ[variable]) / "Inno Setup 6" / "ISCC.exe")
    if environ.get("LOCALAPPDATA"):
        candidates.append(PureWindowsPath(environ["LOCALAPPDATA"]) / "Programs" / "Inno Setup 6" / "ISCC.exe")
    for candidate in candidates:
        if is_file(candidate):
            return candidate
    raise BuildError(
        f"Inno Setup {MIN_INNO} or newer was not found. Install it (https://jrsoftware.org/isinfo.php), "
        f"then pass --iscc <path to ISCC.exe> or set the {ISCC_ENV} environment variable."
    )


def iscc_args(iscc: PurePath, repo: PurePath) -> list[str]:
    """The ISCC command line: where the generated texts and the frozen folders are, and the output name."""
    return [
        str(iscc),
        f"/DBuildDir={repo / 'build' / 'installer'}",
        f"/DDistDir={repo / 'dist'}",
        f"/O{repo / 'dist'}",
        "/FOGK-Setup",
        str(repo / "apps" / "agent" / "installer" / "ogk.iss"),
    ]


def _run(args: Sequence[str], *, cwd: Path, what: str) -> None:
    """Run one tool with list arguments (never a shell string) and turn a failure into a BuildError."""
    print(f"==> {what}")
    try:
        subprocess.run(list(args), cwd=cwd, check=True)  # noqa: S603 - fixed tools, list arguments, no shell
    except (OSError, subprocess.CalledProcessError) as exc:
        raise BuildError(f"{what} failed ({type(exc).__name__}).") from exc


def _pyinstaller(name: str, args: Sequence[str], repo: Path) -> list[str]:
    work = repo / "build" / "pyinstaller"
    return [
        sys.executable,
        "-m",
        "PyInstaller",
        "--distpath",
        str(repo / "dist"),
        "--workpath",
        str(work / name),
        "--specpath",
        str(work),
        *args,
    ]


def stage_privacy(repo: Path) -> None:
    """Copy both PRIVACY texts beside the exe, so the consent text can point at files that exist."""
    target = repo / "dist" / SERVICE_NAME
    (target / "docs" / "en").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(repo / "PRIVACY.md", target / "PRIVACY.md")
    shutil.copyfile(repo / "docs" / "en" / "PRIVACY.md", target / "docs" / "en" / "PRIVACY.md")


def check_licenses(repo: Path) -> None:
    """Refuse to build when a licence text that must travel with the installer is missing.

    Owner: SV-Client · Task: T-122
    """
    needed = [repo / "LICENSE", *(repo / "licenses" / name for name in LICENSE_FILES)]
    if missing := [path.name for path in needed if not path.is_file()]:
        raise BuildError(f"Licence files are missing: {', '.join(missing)}. The installer must contain them.")


def _qt_package_file() -> str | None:
    """Path of `PySide6/__init__.py`, or None when Qt is not installed or that file is missing."""
    spec = importlib.util.find_spec("PySide6")
    return None if spec is None else spec.origin


def check_qt_package() -> None:
    """Refuse to freeze the tray from a damaged Qt package.

    `PySide6` and `PySide6-Essentials` share `PySide6/__init__.py`, so removing the first (T-121) deletes it. On
    Windows that file makes `shiboken6.abi3.dll` findable; without it the build passes but the tray cannot start.

    Owner: SV-Client · Task: T-129
    """
    if _qt_package_file() is None:
        raise BuildError(f"PySide6 is missing or damaged (no `__init__.py`). {QT_REPAIR}")


def check_tray_bundle(folder: Path) -> None:
    """Refuse a tray without its Qt files, or with Qt WebEngine (Chromium), which the licence notice excludes.

    WebEngine gets in when the environment still has the full `PySide6` package from before T-121.

    Owner: SV-Client · Task: T-122
    """
    names = {path.name.casefold() for path in folder.rglob("*")}
    if missing := [name for name in TRAY_FILES if name.casefold() not in names]:
        raise BuildError(f"The frozen tray cannot start, files are missing: {', '.join(missing)}. {QT_REPAIR}")
    if any("webengine" in name for name in names):
        raise BuildError(f"The frozen tray contains Qt WebEngine. {QT_REPAIR}")


def build_tray(repo: Path) -> None:
    """Freeze the tray from a clean folder; a failure stops the build and leaves no half-built tray."""
    folder = repo / "dist" / TRAY_NAME
    shutil.rmtree(folder, ignore_errors=True)
    # PyInstaller's saved analysis of the tray might not notice that Qt was repaired in between.
    shutil.rmtree(repo / "build" / "pyinstaller" / TRAY_NAME, ignore_errors=True)
    try:
        _run(_pyinstaller(TRAY_NAME, tray_pyinstaller_args(repo), repo), cwd=repo, what="freeze the tray")
        check_tray_bundle(folder)
    except BuildError:
        shutil.rmtree(folder, ignore_errors=True)
        raise


def render_texts(repo: Path) -> None:
    """Run the FROZEN exe, which also proves that Babel and the catalogs were bundled correctly."""
    exe = repo / "dist" / SERVICE_NAME / f"{SERVICE_NAME}.exe"
    out = repo / "build" / "installer"
    command = [str(exe), "setup", "texts", "--out", str(out), "--notices", str(repo)]
    _run(command, cwd=repo, what="render the consent and wizard texts")
    for name in ("consent_vi.rtf", "consent_en.rtf", "messages.iss"):
        if not (out / name).is_file():
            raise BuildError(f"`setup texts` did not write {name}.")


def write_checksum(setup: Path) -> Path:
    """Write the SHA-256 beside the installer, in the `sha256sum` format.

    Owner: SV-Client · Task: T-122
    """
    with setup.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    target = setup.with_name(f"{setup.name}.sha256")
    target.write_bytes(f"{digest}  {setup.name}\n".encode())
    return target


def build_installer(repo: Path, iscc_flag: str | None, *, skip_tray: bool = False) -> Path:
    """Run every step in order and return the path of `OGK-Setup.exe`."""
    setup = repo / "dist" / "OGK-Setup.exe"
    for old in (setup, setup.with_name(f"{setup.name}.sha256")):
        old.unlink(missing_ok=True)  # a failed build must not leave an older installer that looks new
    check_licenses(repo)
    if not skip_tray:
        check_qt_package()
    iscc = find_iscc(iscc_flag, os.environ, lambda path: Path(path).is_file())  # fail early, before the long freeze
    _run(_pyinstaller(SERVICE_NAME, service_pyinstaller_args(repo), repo), cwd=repo, what="freeze the service")
    stage_privacy(repo)
    if skip_tray:
        shutil.rmtree(repo / "dist" / TRAY_NAME, ignore_errors=True)
        print("NOTE: --skip-tray given, the installer will not contain the tray.")
    else:
        build_tray(repo)
    render_texts(repo)
    _run(iscc_args(iscc, repo), cwd=repo, what="compile the installer")
    if not setup.is_file():
        raise BuildError("ISCC finished but dist\\OGK-Setup.exe is missing.")
    write_checksum(setup)
    return setup


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point: 0 = built, 1 = a step failed, 2 = not on Windows."""
    parser = argparse.ArgumentParser(description="Build dist\\OGK-Setup.exe (Windows only).")
    parser.add_argument(
        "--iscc", help="path to ISCC.exe (default: the ISCC variable, Program Files, then the per-user Programs folder)"
    )
    parser.add_argument("--skip-tray", action="store_true", help="do not freeze or package the tray")
    options = parser.parse_args(argv)
    try:
        require_windows()
    except BuildError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        setup = build_installer(REPO_ROOT, options.iscc, skip_tray=options.skip_tray)
    except BuildError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Built {setup}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
