"""Catalog values: the six categories, NT6 protection and the 6-11 preset table (F2.4, NT6).

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

import pytest
from ogk_server.application.catalog import CATEGORIES, Catalog, CatalogEntry, Nt6List
from ogk_server.application.presets import PRESET_6_11, PRESETS


def test_f2_4_the_six_categories_are_in_the_pdd_order() -> None:
    assert CATEGORIES == ("education", "entertainment", "social", "games", "adult", "uncategorized")


@pytest.mark.parametrize(
    ("suffix", "protected"),
    [
        ("moet.gov.vn", True),  # equal
        ("portal.moet.gov.vn", True),  # a subdomain
        ("MOET.gov.vn.", True),  # case and a trailing dot do not hide it
        ("gov.vn", False),  # a parent of an NT6 entry is not protected (the PC's NT6 filter runs first)
        ("xmoet.gov.vn", False),  # a look-alike label is another name
        ("example.test", False),
    ],
)
def test_nt6_protects_equal_or_subdomain_only(suffix: str, protected: bool) -> None:
    assert Nt6List(frozenset({"moet.gov.vn"})).protects(suffix) is protected


def test_f2_4_catalog_splits_domains_and_apps() -> None:
    domain = CatalogEntry("wiki.example", "domain", "education", "allow")
    app = CatalogEntry("game.exe", "app", "games", "limit")
    catalog = Catalog((domain, app))
    assert catalog.domains == (domain,)
    assert catalog.apps == (app,)


def test_f2_4_preset_6_11_covers_the_six_categories_with_the_pdd_values() -> None:
    assert set(PRESET_6_11) == set(CATEGORIES)
    assert PRESET_6_11["education"] == ("allow", None)
    assert PRESET_6_11["entertainment"] == ("limit", 60)
    assert PRESET_6_11["games"] == ("limit", 45)
    assert PRESET_6_11["social"] == ("block", None)
    assert PRESET_6_11["adult"] == ("block", None)
    assert PRESET_6_11["uncategorized"] == ("allow", None)
    assert PRESETS == {"6-11": PRESET_6_11}
