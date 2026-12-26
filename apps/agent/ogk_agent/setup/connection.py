"""Read only the HTTPS trust settings needed before a PC has an identity.

Owner: SV-Client · Task: T-109
"""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from ogk_agent.service.config import AgentConfig
from ogk_agent.setup.bundle import RESERVED_CA_FILENAME, BundleError, _resolve_ca_file

_MAX_CONNECTION_BYTES = 64 * 1024
_MAX_CA_BYTES = 256 * 1024


@dataclass(frozen=True, slots=True)
class Connection:
    """Keep the exact CA bytes used for enrollment so the service uses the same trust anchor."""

    config: AgentConfig = field(repr=False)
    ca_pem: bytes = field(repr=False)

    def installed_config(self, data_dir: Path) -> str:
        """Write only validated connection settings and point to the installed copy of the CA."""
        return (
            f"server_url = {json.dumps(self.config.server_url, ensure_ascii=False)}\n"
            f"ca_file = {json.dumps(str(data_dir.resolve() / RESERVED_CA_FILENAME), ensure_ascii=False)}\n"
            f"spki_pins = {json.dumps(self.config.spki_pins)}\n"
        )


def _read_limited(path: Path, limit: int) -> bytes:
    """Read a regular, bounded file so a connection folder cannot supply a stream or an enormous file."""
    if path.is_symlink() or not path.is_file():
        raise BundleError("bundle_invalid_config")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if not raw or len(raw) > limit:
        raise BundleError("bundle_invalid_config")
    return raw


def validate_connection_folder(folder: Path) -> Connection:
    """Load a connection folder with no token or identity and require HTTPS, a CA, and SPKI pins."""
    try:
        raw = _read_limited(folder / "config.toml", _MAX_CONNECTION_BYTES)
        settings = tomllib.loads(raw.decode("utf-8"))
        if set(settings) != {"server_url", "ca_file", "spki_pins"}:
            raise BundleError("bundle_invalid_config")
        ca_value = settings["ca_file"]
        if not isinstance(ca_value, str) or not ca_value or "\x00" in ca_value:
            raise BundleError("bundle_invalid_config")
        ca_path = _resolve_ca_file(folder, ca_value, PureWindowsPath)
        if ca_path is None:
            raise BundleError("bundle_missing_ca")
        config = AgentConfig(
            server_url=settings["server_url"], ca_file=str(ca_path.absolute()), spki_pins=settings["spki_pins"]
        )
        if config.server_url is None:
            raise BundleError("bundle_invalid_config")
        return Connection(config, _read_limited(ca_path, _MAX_CA_BYTES))
    except BundleError:
        raise
    except (OSError, ValueError, RecursionError):
        raise BundleError("bundle_invalid_config") from None
