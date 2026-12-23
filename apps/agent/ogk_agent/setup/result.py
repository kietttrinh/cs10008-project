"""Shared result type and small pure helpers for setup steps.

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from ogk_agent.platform.ports import AdapterDns
from ogk_agent.platform.setup_ports import TRUSTED_OWNER_SIDS, PathSecurity

SERVICE_SUBPATH = Path("ogk-service") / "ogk-service.exe"
TRAY_SUBPATH = Path("ogk-tray") / "ogk-tray.exe"


@dataclass(frozen=True, slots=True)
class StepResult:
    """Outcome of one `ogk-service.exe setup <step>` invocation.

    `exit_code` follows the contract: 0 = done, 1 = refused or failed, 2 = usage.
    `result_code` is printed on the final stdout line as `RESULT <result_code>`.
    `message_key` and `params` render the VI/EN user-facing lines before it.

    Owner: SV-Client · Task: T-060
    """

    exit_code: int
    result_code: str
    message_key: str
    params: dict[str, object] = field(default_factory=dict)


def default_install_dir(environ: Mapping[str, str] = os.environ) -> Path:
    """Return the fixed 64-bit Program Files install directory (`%ProgramFiles%\\OGK`).

    Owner: SV-Client · Task: T-060
    """
    base = environ.get("ProgramFiles") or environ.get("PROGRAMFILES") or r"C:\Program Files"
    return Path(base) / "OGK"


def is_loopback_address(address: str) -> bool:
    """Return True when `address` is an IPv4 or IPv6 loopback address (`127.x` or `::1`).

    Owner: SV-Client · Task: T-060
    """
    raw = address.partition("%")[0]
    try:
        parsed = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped.is_loopback
    return parsed.is_loopback


def has_loopback_adapter(adapters: list[AdapterDns]) -> bool:
    """Return True when any adapter (including disconnected ones) lists a loopback DNS server.

    Owner: SV-Client · Task: T-060
    """
    return any(is_loopback_address(server) for adapter in adapters for server in adapter.servers)


def path_is_safe(security: PathSecurity) -> bool:
    """Return True when a path is absent, or present without reparse/untrusted owner/non-admin write.

    Owner: SV-Client · Task: T-060
    """
    if not security.exists:
        return True
    if security.is_reparse:
        return False
    if security.owner_sid not in TRUSTED_OWNER_SIDS:
        return False
    return not security.non_admin_writable


def normalize_bin_path(raw: str | None) -> str:
    """Strip surrounding quotes and normalize case/slashes for comparing Windows exe paths.

    Owner: SV-Client · Task: T-060
    """
    if not raw:
        return ""
    stripped = raw.strip()
    if stripped.startswith('"') and '"' in stripped[1:]:
        # Take the quoted executable path, ignoring any trailing arguments.
        stripped = stripped[1 : stripped.index('"', 1)]
    return stripped.replace("/", "\\").casefold()
