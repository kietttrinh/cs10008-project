"""Age presets: the verdict and daily budget of each of the six categories (F2.4, F1.6).

``PRESETS`` is keyed by ``child.age_preset``; ages 12-15 and ``custom`` have no table yet, so a
child of those ages starts without restrictions (spec T-032 §3).

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property

from ogk_server.application.catalog import Catalog, Nt6List, Verdict

CategoryPreset = tuple[Verdict, int | None]  # (verdict, daily budget in minutes or None = no limit)

PRESET_6_11: dict[str, CategoryPreset] = {
    "education": ("allow", None),
    "entertainment": ("limit", 60),
    "games": ("limit", 45),
    "social": ("block", None),
    "adult": ("block", None),
    "uncategorized": ("allow", None),
}
PRESETS: dict[str, dict[str, CategoryPreset]] = {"6-11": PRESET_6_11}


@dataclass(frozen=True)
class PresetCatalog:
    """Everything a preset needs, loaded once at startup and shared by ``CreateChild`` and the preset route."""

    catalog: Catalog
    nt6: Nt6List
    presets: dict[str, dict[str, CategoryPreset]] = field(default_factory=lambda: dict(PRESETS))

    @cached_property
    def domain_keys(self) -> frozenset[str]:
        """Suffixes of the catalog: rules for these never count against the parent's own-rule cap."""
        return frozenset(entry.key for entry in self.catalog.domains)

    @cached_property
    def app_keys(self) -> frozenset[str]:
        return frozenset(f"name:{entry.key}" for entry in self.catalog.apps)  # the ``app_key`` of a name rule
