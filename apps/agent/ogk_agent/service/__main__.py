"""Exe entry point: no arguments -> hand over to the SCM; with arguments -> a command.

    python -m ogk_agent.service debug            run in the console, any OS (Ctrl+C stops)
    python -m ogk_agent.service start | stop     standard pywin32 commands (Windows)
    install / remove                             use the scripts in apps/agent/installer/dev/

With no argument the process expects to have been started BY the Service Control
Manager: that is how the service runs, registered as `python.exe -m ogk_agent.service`
by the developer scripts, and later as the packaged `ogk-service.exe` (T-060).

The Windows module is imported only inside the Windows branch, so this file can be
imported, type-checked and tested on macOS and Linux. Imports are absolute because
PyInstaller runs this file as a plain script.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Sequence

from ogk_agent.service.host import ServiceEntry

# A developer message for someone who runs the service on the wrong OS; the product's
# user-visible strings (service name and description) are in the catalogs.
NOT_WINDOWS = (
    "The OGK service runs only on Windows 10/11. On this system use "
    "'python -m ogk_agent.service debug', the tests and the fakes."
)
USE_DEV_SCRIPTS = (
    "Install and remove the service with apps/agent/installer/dev/Install-OgkService.ps1 and "
    "Remove-OgkService.ps1 (elevated PowerShell). pywin32's own 'install' registers "
    "pythonservice.exe, which fails with error 1053 inside a uv virtual environment."
)


def _load_windows_entry() -> ServiceEntry:
    """Import the pywin32 adapter only now, on Windows. Owner: SV-Client · Task: T-013"""
    from ogk_agent.platform.windows.service_framework import WindowsServiceEntry

    return WindowsServiceEntry()


def _run_debug() -> int:
    """Run the production agent in the console. Owner: SV-Client · Task: T-013"""
    from ogk_agent.service.agent import build_production_agent
    from ogk_agent.service.console import run_console

    return run_console(build_production_agent)


def main(
    argv: Sequence[str] | None = None,
    *,
    platform: str = sys.platform,
    load_entry: Callable[[], ServiceEntry] = _load_windows_entry,
    run_debug: Callable[[], int] = _run_debug,
) -> int:
    """Choose the branch and return the process exit code (2 = refused).

    Owner: SV-Client · Task: T-013
    """
    args = list(sys.argv if argv is None else argv)
    command = args[1] if len(args) > 1 else ""
    if command == "debug":  # no SCM and no pywin32: works on every OS
        return run_debug()
    if platform != "win32":
        print(NOT_WINDOWS, file=sys.stderr)
        return 2
    if command in ("install", "remove"):
        print(USE_DEV_SCRIPTS, file=sys.stderr)
        return 2
    entry = load_entry()
    if not command:
        entry.run_under_scm()
        return 0
    return entry.handle_command_line(args)


if __name__ == "__main__":
    sys.exit(main())
