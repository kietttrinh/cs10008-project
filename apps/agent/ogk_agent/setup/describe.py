"""Preview a validated connection folder without installing or contacting the server.

Owner: SV-Client · Task: T-116
"""

from __future__ import annotations

from pathlib import Path

from ogk_agent.platform.setup_ports import SetupHost, SetupHostError
from ogk_agent.service.config import ConfigError
from ogk_agent.service.sync_tls import make_tls_context
from ogk_agent.setup.bundle import BundleError
from ogk_agent.setup.connection import validate_connection_folder
from ogk_agent.setup.result import StepResult, path_is_safe


def _is_protected(host: SetupHost, folder: Path) -> bool:
    """Check the folder, its settings and its parent: whoever controls the parent can swap the folder.

    Owner: SV-Client · Task: T-116
    """
    try:
        paths = (folder.parent, folder, folder / "config.toml")
        return all(path_is_safe(host.inspect_path(path)) for path in paths)
    except SetupHostError:
        return False


def _is_plain(address: str) -> bool:
    """Refuse invisible or right-to-left characters that could make another server look like the right one.

    Owner: SV-Client · Task: T-116
    """
    return address.isascii() and address.isprintable()


def run_describe_connection(folder: Path, *, host: SetupHost, require_protected: bool) -> tuple[StepResult, str | None]:
    """Return the validated address as the wizard's single display line.

    Owner: SV-Client · Task: T-116
    """
    if require_protected and not _is_protected(host, folder):
        return StepResult(1, "unsafe_path", "installer.bundle_invalid"), None
    try:
        connection = validate_connection_folder(folder)
        make_tls_context(connection.config, ca_pem=connection.ca_pem)  # refuse a damaged CA here, not while pairing
    except (BundleError, ConfigError, ValueError, OSError):  # ssl.SSLError is an OSError
        return StepResult(1, "bundle_invalid", "installer.bundle_invalid"), None
    address = connection.config.server_url
    if address is None or not _is_plain(address):
        return StepResult(1, "bundle_invalid", "installer.bundle_invalid"), None
    return StepResult(0, "ok", "installer.preflight_ok"), address
