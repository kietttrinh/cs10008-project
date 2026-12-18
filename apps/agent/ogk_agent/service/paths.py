"""Where the agent keeps its data.

On Windows: `%ProgramData%\\OGK` (the service runs as LocalSystem; ACL hardening of the
folder is T-060/T-053). Anywhere else, only the console debug mode runs, so a folder
in the system temp directory is used instead.

Plain Python (no Windows API), so the choice is tested on every OS.

Owner: SV-Client · Task: T-013
"""

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path


def resolve_service_data_dir(*, platform: str = sys.platform, environ: Mapping[str, str] = os.environ) -> Path:
    """Return the agent's data folder path WITHOUT creating it on disk.

    Owner: SV-Client · Task: T-060
    """
    if platform == "win32":
        return Path(environ.get("PROGRAMDATA", r"C:\ProgramData")) / "OGK"
    return Path(tempfile.gettempdir()) / "ogk-debug"


def service_data_dir(*, platform: str = sys.platform, environ: Mapping[str, str] = os.environ) -> Path:
    """Return the agent's data folder, created if missing.

    Owner: SV-Client · Task: T-013
    """
    folder = resolve_service_data_dir(platform=platform, environ=environ)
    folder.mkdir(parents=True, exist_ok=True)
    return folder
