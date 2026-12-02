"""Find the NT6 list in an installation or a source checkout.

Owner: SV-Client · Task: T-021
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator
from pathlib import Path

import structlog

from ogk_agent.service.paths import service_data_dir

log = structlog.get_logger()
_FILENAME = "nt6_allowlist.json"


def find_nt6_allowlist(data_dir: Path | None = None) -> frozenset[str]:
    """Prefer the provisioned file so an installation can supply its own release list."""
    folder = data_dir if data_dir is not None else service_data_dir()
    for candidate in (folder / _FILENAME, *_checkout_allowlists()):
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RecursionError):
            log.warning("nt6_list_invalid", code="nt6_list_invalid")
            continue
        domains = data.get("domains") if isinstance(data, dict) else None
        if isinstance(domains, list) and all(isinstance(domain, str) for domain in domains):
            return frozenset(domains)
        log.warning("nt6_list_invalid", code="nt6_list_invalid")
    log.warning("nt6_list_missing", code="nt6_list_missing")
    return frozenset()


def _checkout_allowlists() -> Iterator[Path]:
    return (parent / "data" / _FILENAME for parent in Path(__file__).resolve().parents)


def dev_tray_available() -> bool:
    """Limit the stand-in to source checkouts, where the development signer also lives."""
    agent_checkout = Path(__file__).resolve().parents[2]
    return not getattr(sys, "frozen", False) and (agent_checkout / "devkit" / "sign_policy.py").is_file()
