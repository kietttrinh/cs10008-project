"""The built-in catalog of known domains and apps, and the NT6 allowlist (F2.4, NT6).

Pure values, no I/O: ``infra/catalog_loader.py`` reads ``data/categories.csv`` and
``data/nt6_allowlist.json`` once at startup and builds these. The change objects of
``policy_changes.py`` consult them when a preset or a rule is applied.

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

CATEGORIES = ("education", "entertainment", "social", "games", "adult", "uncategorized")  # F2.4 order
VERDICTS = ("allow", "block", "limit")

Verdict = Literal["allow", "block", "limit"]
Kind = Literal["domain", "app"]


@dataclass(frozen=True)
class CatalogEntry:
    """One known domain (suffix, lower case) or executable (file name, lower case) with its category and verdict."""

    key: str
    kind: Kind
    category: str
    verdict: Verdict


@dataclass(frozen=True)
class Catalog:
    entries: tuple[CatalogEntry, ...] = ()

    @property
    def domains(self) -> tuple[CatalogEntry, ...]:
        return tuple(entry for entry in self.entries if entry.kind == "domain")

    @property
    def apps(self) -> tuple[CatalogEntry, ...]:
        return tuple(entry for entry in self.entries if entry.kind == "app")


def normalise_suffix(name: str) -> str:
    """Lower case, no trailing dot: the form every domain key is stored and compared in."""
    return name.lower().rstrip(".")


@dataclass(frozen=True)
class Nt6List:
    """Domains that are never blocked (NT6): the entries and everything under them."""

    suffixes: frozenset[str] = frozenset()

    def protects(self, suffix: str) -> bool:
        name = normalise_suffix(suffix)
        return any(name == entry or name.endswith("." + entry) for entry in self.suffixes)
