"""Exe entry point: no arguments -> hand over to the SCM; with arguments -> install/remove/...

    python -m ogk_agent.service install   (as administrator)
    python -m ogk_agent.service start | stop | remove | debug

With no argument the process expects to have been started BY the Service Control
Manager (this is how the packaged `ogk-service.exe` runs, T-060).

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
NOT_WINDOWS = "The OGK service runs only on Windows 10/11. Use the tests and fakes on this system."


def _load_windows_entry() -> ServiceEntry:
    from ogk_agent.platform.windows.service_framework import WindowsServiceEntry

    return WindowsServiceEntry()


def main(
    argv: Sequence[str] | None = None,
    *,
    platform: str = sys.platform,
    load_entry: Callable[[], ServiceEntry] = _load_windows_entry,
) -> int:
    """Choose the branch and return the process exit code (2 = not Windows).

    Owner: SV-Client · Task: T-013
    """
    args = list(sys.argv if argv is None else argv)
    if platform != "win32":
        print(NOT_WINDOWS, file=sys.stderr)
        return 2
    entry = load_entry()
    if len(args) <= 1:
        entry.run_under_scm()
        return 0
    return entry.handle_command_line(args)


if __name__ == "__main__":
    sys.exit(main())
