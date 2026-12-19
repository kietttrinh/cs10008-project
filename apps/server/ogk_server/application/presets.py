"""Age presets: the verdict and daily budget of each of the six categories (F2.4, F1.6).

``PRESETS`` is keyed by ``child.age_preset``; ages 12-15 and ``custom`` have no table yet, so a
child of those ages starts without restrictions (spec T-032 §3).

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

from ogk_server.application.catalog import Verdict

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
