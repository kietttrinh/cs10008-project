"""Read ``data/categories.csv`` and ``data/nt6_allowlist.json`` strictly, once at startup (F2.4, NT6).

A broken file is a release bug, not a runtime condition: loading raises ``CatalogError`` and the
server does not start. The message names the line only, never the content of a row.

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from ogk_core.domain.policy import HOSTNAME_MAX_LENGTH, HOSTNAME_PATTERN, ProcessInfo

from ogk_server.application.catalog import (
    CATEGORIES,
    VERDICTS,
    Catalog,
    CatalogEntry,
    Kind,
    Nt6List,
    normalise_suffix,
)

_HEADER = ["domain_or_exe", "category", "age_preset_6_11"]
_HOSTNAME = re.compile(HOSTNAME_PATTERN)
_FILE = "categories.csv"
# The catalog goes into every 6-11 child's v1 and is downloaded by the agent without compression, in
# 30 s, body included: it must stay small (spec T-032 §4). A bigger file is a release bug.
MAX_CATALOG_DOMAINS = 1000  # ≈ 90 KB of signed body: a policy this size still downloads in a few RTT (net-review)
MAX_CATALOG_APPS = 200


class CatalogError(Exception):
    """A catalog or allowlist file that must not be used; the text never quotes the file."""


def _host(value: str) -> str | None:
    name = normalise_suffix(value)
    return name if 0 < len(name) <= HOSTNAME_MAX_LENGTH and _HOSTNAME.fullmatch(name) else None


def _app(value: str) -> str | None:
    try:
        return str(ProcessInfo(value, None).exe_name).casefold()
    except ValueError:
        return None


def _entry(row: list[str]) -> CatalogEntry | None:
    """The entry of one data row, or ``None`` if the row is not valid."""
    if len(row) != 3:
        return None
    raw, category, verdict = (cell.strip() for cell in row)
    if category not in CATEGORIES or verdict not in VERDICTS:
        return None
    kind: Kind = "app" if raw.lower().endswith(".exe") else "domain"
    key = _app(raw) if kind == "app" else _host(raw)
    if key is None:
        return None
    return CatalogEntry(key, kind, category, verdict)  # type: ignore[arg-type]  # checked against VERDICTS


def load_catalog(path: Path) -> Catalog:
    """``Catalog`` of the file; ``CatalogError("categories.csv line N")`` for the first bad line."""
    entries: list[CatalogEntry] = []
    seen: set[tuple[Kind, str]] = set()
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        for row in reader:
            line = reader.line_num
            if line == 1:
                if [cell.strip() for cell in row] != _HEADER:
                    raise CatalogError(f"{_FILE} line 1")
                continue
            if not row or not "".join(row).strip() or row[0].lstrip().startswith("#"):
                continue
            entry = _entry(row)
            if entry is None or (entry.kind, entry.key) in seen:
                raise CatalogError(f"{_FILE} line {line}")
            seen.add((entry.kind, entry.key))
            entries.append(entry)
    catalog = Catalog(tuple(entries))
    if len(catalog.domains) > MAX_CATALOG_DOMAINS or len(catalog.apps) > MAX_CATALOG_APPS:
        raise CatalogError(f"{_FILE} has too many rows")
    return catalog


def load_nt6(path: Path) -> Nt6List:
    """``Nt6List`` of the ``domains`` array; any other shape or a bad host name is a ``CatalogError``."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise CatalogError("nt6_allowlist.json is not readable JSON") from None
    domains = data.get("domains") if isinstance(data, dict) else None
    if not isinstance(domains, list) or not all(isinstance(item, str) for item in domains):
        raise CatalogError("nt6_allowlist.json needs a 'domains' list of strings")
    names = [_host(item) for item in domains]
    if any(name is None for name in names):
        raise CatalogError("nt6_allowlist.json holds an invalid host name")
    return Nt6List(frozenset(name for name in names if name is not None))
