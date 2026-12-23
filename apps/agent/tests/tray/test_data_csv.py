"""Owner: SV-UI · Task: T-034 — Schema, count, NT6, and safety checks for data/categories.csv."""

from __future__ import annotations

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
CATEGORIES_CSV = ROOT / "data" / "categories.csv"
NT6_ALLOWLIST_JSON = ROOT / "data" / "nt6_allowlist.json"

VALID_CATEGORIES = frozenset({"education", "entertainment", "social", "games", "adult", "uncategorized"})
VALID_PRESETS = frozenset({"allow", "limit", "block"})
SAFE_TEST_SUFFIXES = (".example", ".test")
SEARCH_ENGINE_HOSTS = ("google.com", "google.com.vn", "bing.com", "duckduckgo.com")
ZALO_ENTRIES = ("zalo.me", "chat.zalo.me", "zalo.exe")


def _read_csv_rows(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    lines = [
        line
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    reader = csv.DictReader(lines)
    assert reader.fieldnames is not None
    rows = list(reader)
    for idx, row in enumerate(rows, start=2):
        assert None not in row, f"Extra columns at row {idx}"
        assert all(val is not None for val in row.values()), f"Missing columns at row {idx}"
    return list(reader.fieldnames), rows


def _is_safe_simulated(value: str) -> bool:
    return value.strip().lower().endswith(SAFE_TEST_SUFFIXES)


def test_f2_4_categories_csv_schema_and_count() -> None:
    fields, rows = _read_csv_rows(CATEGORIES_CSV)
    assert fields == ["domain_or_exe", "category", "age_preset_6_11"]
    assert len(rows) >= 200

    seen: set[str] = set()
    categories_present: set[str] = set()
    by_key: dict[str, tuple[str, str]] = {}
    for row in rows:
        key = row["domain_or_exe"].strip().lower()
        cat = row["category"].strip().lower()
        preset = row["age_preset_6_11"].strip().lower()
        assert key and key not in seen, f"Duplicate or empty entry: {key}"
        assert cat in VALID_CATEGORIES, f"Invalid category: {cat}"
        assert preset in VALID_PRESETS, f"Invalid preset: {preset}"
        seen.add(key)
        categories_present.add(cat)
        by_key[key] = (cat, preset)

    assert categories_present == VALID_CATEGORIES
    assert any(key.endswith(".exe") for key in by_key), "categories.csv must include .exe app entries"

    nt6_domains = [d.strip().lower() for d in json.loads(NT6_ALLOWLIST_JSON.read_text(encoding="utf-8"))["domains"]]
    matched_nt6 = [d for d in nt6_domains if d in by_key]
    assert matched_nt6, "categories.csv must include NT6 allowlist domains"
    for domain in matched_nt6:
        assert by_key[domain][1] == "allow", f"NT6 domain {domain!r} must be allow"

    for host in SEARCH_ENGINE_HOSTS:
        assert by_key[host][1] == "allow", f"Search engine {host!r} must be allow so SafeSearch can apply"

    for entry in ZALO_ENTRIES:
        assert by_key[entry][1] == "allow", f"Zalo entry {entry!r} must be allow (exception over social block)"


def test_f2_4_no_real_adult_domains() -> None:
    _, cat_rows = _read_csv_rows(CATEGORIES_CSV)
    for row in cat_rows:
        if row["category"].strip().lower() == "adult":
            assert _is_safe_simulated(row["domain_or_exe"]), f"Unsafe adult entry: {row['domain_or_exe']}"
