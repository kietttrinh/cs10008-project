"""Find the data lists (NT6 allowlist, DoH endpoints) in an installation or a source checkout.

Owner: SV-Client · Task: T-021, T-052, T-060
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

import structlog
from ogk_core.domain.registrable import PublicSuffixes

from ogk_agent.platform.ports import DohEndpoint
from ogk_agent.service.config import normalize_host
from ogk_agent.service.paths import service_data_dir

log = structlog.get_logger()
# Sub-folder of a frozen build that holds the data files. `installer/build.py` copies them to this very name.
BUNDLED_DATA_DIR = "data"
_FILENAME = "nt6_allowlist.json"
_DOH_FILENAME = "doh_endpoints.csv"
_DOH_HEADER = ["host", "ip", "note"]
_MAX_DOH_BYTES = 64 * 1024  # cap how much we read so an oversized file is rejected without loading it whole
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
# At least two labels: a one-label entry such as "com" would block a whole top-level domain.
_HOSTNAME = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}", re.ASCII | re.IGNORECASE)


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


def find_public_suffixes(data_dir: Path) -> PublicSuffixes | None:
    """Load the offline snapshot: the provisioned data folder, then either an installed build or a checkout.

    Order: the provisioned data folder first; then, in an installed (frozen) build, only the folders of that
    build, or, when running from source, the repository checkout. Never both (see `_bundled_files`).

    Why the frozen folders: the installed service has no repository above it, so without them every PC that
    ran the installer would silently record no `domain_query` rows (T-103).
    """
    filename = "public_suffix_snapshot.dat"
    for candidate in (data_dir / filename, *_bundled_files(filename)):
        try:
            suffixes = PublicSuffixes.parse(candidate.read_text(encoding="utf-8-sig"))
            if suffixes.rules:
                return suffixes
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            pass
        log.warning("public_suffix_snapshot_invalid")
    log.warning("public_suffix_snapshot_unavailable")
    return None


def server_url_host(url: object) -> str | None:
    """The host name inside the configured server URL, or None when it is not a plain DNS name.

    Why: the agent must always be able to resolve its own OGK server, so that name has to be on the NT6 list
    next to the file's entries. Only the host is taken: a port, a path, a query or a user name in the URL never
    becomes part of the exemption. An IP literal (nothing to resolve), a one-label name ("localhost") and anything
    that is not a valid DNS name give None, so a strange URL can never widen the exemption. A name with non-ASCII
    letters is returned in its ASCII (IDNA) form, the form that appears in DNS queries. The host rules come from
    `normalize_host`, the same function the config check uses.

    Owner: SV-Client · Task: T-064
    """
    if not isinstance(url, str):
        return None
    try:
        host = urlsplit(url).hostname  # lower-cased; the user info and the port are already removed
    except ValueError:
        return None
    host = normalize_host(host) if host else None  # one trailing dot off, IDNA for non-ASCII, no empty label
    if host is None or len(host) > 253 or not _HOSTNAME.fullmatch(host):
        return None
    if host.rsplit(".", 1)[-1].isdigit():
        return None  # "192.0.2.7" and look-alikes such as "1.2.3.999": a real top-level domain is never all digits
    return host


def find_doh_endpoints(data_dir: Path | None = None) -> tuple[DohEndpoint, ...]:
    """Known DoH providers: the provisioned list first, then the checkout's; () if neither is usable.

    Owner: SV-Client · Task: T-052
    """
    folder = data_dir if data_dir is not None else service_data_dir()
    for candidate in (folder / _DOH_FILENAME, *_bundled_files(_DOH_FILENAME)):
        try:
            with candidate.open("rb") as file:
                raw = file.read(_MAX_DOH_BYTES + 1)
            if len(raw) > _MAX_DOH_BYTES:
                raise ValueError("doh_list_too_large")
            # "utf-8-sig" also accepts the byte order mark that Windows editors may add.
            return _parse_doh_list(raw.decode("utf-8-sig"))
        except FileNotFoundError:
            continue
        except (OSError, ValueError, csv.Error):  # the error text may quote the file: log a code only
            log.warning("doh_list_invalid", code="doh_list_invalid")
    log.warning("doh_list_missing", code="doh_list_missing")
    return ()


def _parse_doh_list(text: str) -> tuple[DohEndpoint, ...]:
    """Group `host,ip,note` rows by host in file order; one bad row rejects the whole file.

    A list without any row is invalid too, so an empty provisioned file cannot silently
    switch DoH blocking off.

    Owner: SV-Client · Task: T-052
    """
    lines = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    rows = csv.reader(lines, strict=True)
    if next(rows, None) != _DOH_HEADER:
        raise ValueError("doh_list_header")
    groups: dict[str, list[str]] = {}
    for host, address, _note in rows:  # a row with another number of columns raises ValueError
        if len(host) > 253 or not _HOSTNAME.fullmatch(host):
            raise ValueError("doh_list_host")
        parsed = ipaddress.ip_address(address)
        # Reject IPv6 zone/scope IDs (such as fe80::1%3) early because the firewall refuses them later.
        if getattr(parsed, "scope_id", None) is not None:
            raise ValueError("doh_list_scope")
        groups.setdefault(host.lower(), []).append(str(parsed))
    if not groups:
        raise ValueError("doh_list_empty")
    return tuple(DohEndpoint(host, tuple(addresses)) for host, addresses in groups.items())


def _checkout_allowlists() -> Iterator[Path]:
    return _bundled_files(_FILENAME)


def _bundled_files(filename: str) -> Iterator[Path]:
    """Where a shipped data file can be: the folders of an installed (frozen) build, or else a source checkout.

    Why not both: a frozen service has no repository above it, but `C:\\data` (or any folder above the install)
    can be created by a standard user. Searching it would let a child plant a list that the service trusts
    whenever the bundled copy is missing, so an installed build looks only in its own folders.
    """
    if getattr(sys, "frozen", False):
        return _frozen_files(filename)
    return _checkout_files(filename)


def _frozen_files(filename: str) -> Iterator[Path]:
    """`data/<filename>` inside a PyInstaller build: the bundle folder, then the folder of the exe.

    Why: a frozen exe has no repository above it, so the checkout search finds nothing. `sys.frozen` is
    set only by PyInstaller; on a source checkout this yields nothing, so a stray `sys._MEIPASS` cannot add
    a search folder. The provisioned folder is still tried before these (see the callers).

    Owner: SV-Client · Task: T-060
    """
    if not getattr(sys, "frozen", False):
        return
    bundle = getattr(sys, "_MEIPASS", None)  # onedir builds unpack to the `_internal` folder
    if isinstance(bundle, str) and bundle:
        yield Path(bundle) / BUNDLED_DATA_DIR / filename
    yield Path(sys.executable).resolve().parent / BUNDLED_DATA_DIR / filename


def _checkout_files(filename: str) -> Iterator[Path]:
    """Every `data/<filename>` above this module, nearest first (only a source checkout has one)."""
    return (parent / "data" / filename for parent in Path(__file__).resolve().parents)


def dev_tray_available() -> bool:
    """Limit the stand-in to source checkouts, where the development signer also lives."""
    agent_checkout = Path(__file__).resolve().parents[2]
    return not getattr(sys, "frozen", False) and (agent_checkout / "devkit" / "sign_policy.py").is_file()
