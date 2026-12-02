"""Owner: SV-UI · Task: T-034 — Schema, count, NT6, and safety checks for data CSVs."""

from __future__ import annotations

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
CATEGORIES_CSV = ROOT / "data" / "categories.csv"
TEST_DOMAINS_CSV = ROOT / "data" / "test_domains.csv"

VALID_CATEGORIES = frozenset({"education", "entertainment", "social", "games", "adult", "uncategorized"})
VALID_PRESETS = frozenset({"allow", "limit", "block"})
VALID_EXPECTED = frozenset({"allow", "block"})
SAFE_TEST_SUFFIXES = (".example", ".test", ".invalid")
EXPECTED_GROUP_COUNTS = {
    "education": 20,
    "entertainment": 10,
    "social": 8,
    "games": 7,
    "doh": 5,
    "simulated": 10,
}


def _read_csv_rows(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    lines = [
        line for line in path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")
    ]
    reader = csv.DictReader(lines)
    assert reader.fieldnames is not None
    return list(reader.fieldnames), list(reader)


def _is_safe_simulated(value: str) -> bool:
    host = value.lower().strip()
    return host.endswith(SAFE_TEST_SUFFIXES) or host.endswith("-sim.exe")


def test_f2_4_categories_csv_schema_and_count() -> None:
    fields, rows = _read_csv_rows(CATEGORIES_CSV)
    assert fields == ["domain_or_exe", "category", "age_preset_6_11"]
    assert len(rows) >= 200

    seen: set[str] = set()
    categories_present: set[str] = set()
    by_key: dict[str, tuple[str, str]] = {}
    for row in rows:
        key = row["domain_or_exe"].strip().lower()
        cat = row["category"].strip()
        preset = row["age_preset_6_11"].strip()
        assert key and key not in seen, f"Duplicate or empty entry: {key}"
        assert cat in VALID_CATEGORIES, f"Invalid category: {cat}"
        assert preset in VALID_PRESETS, f"Invalid preset: {preset}"
        seen.add(key)
        categories_present.add(cat)
        by_key[key] = (cat, preset)

    assert categories_present == VALID_CATEGORIES
    assert by_key["111.gov.vn"][1] == "allow"
    assert by_key["moet.gov.vn"][1] == "allow"
    assert by_key["school.example.edu.vn"][1] == "allow"


def test_f2_4_no_real_adult_domains() -> None:
    _, cat_rows = _read_csv_rows(CATEGORIES_CSV)
    for row in cat_rows:
        if row["category"] == "adult":
            assert _is_safe_simulated(row["domain_or_exe"]), f"Unsafe adult entry: {row['domain_or_exe']}"

    _, test_rows = _read_csv_rows(TEST_DOMAINS_CSV)
    for row in test_rows:
        if row["group"] == "simulated":
            assert _is_safe_simulated(row["domain"]), f"Unsafe simulated domain: {row['domain']}"


def test_f2_3_test_domains_matches_test_plan() -> None:
    fields, rows = _read_csv_rows(TEST_DOMAINS_CSV)
    assert fields == ["domain", "group", "expected"]
    assert len(rows) == 60

    seen: set[str] = set()
    counts: dict[str, int] = {group: 0 for group in EXPECTED_GROUP_COUNTS}
    for row in rows:
        domain = row["domain"].strip().lower()
        group = row["group"].strip()
        expected = row["expected"].strip()
        assert domain and domain not in seen, f"Duplicate or empty domain: {domain}"
        assert group in EXPECTED_GROUP_COUNTS, f"Unexpected group: {group}"
        assert expected in VALID_EXPECTED, f"Invalid expected verdict: {expected}"
        seen.add(domain)
        counts[group] += 1
        if group in {"social", "doh", "simulated"}:
            assert expected == "block"
        elif group == "education":
            assert expected == "allow"

    assert counts == EXPECTED_GROUP_COUNTS
    assert any(row["domain"] == "sub.blocked-1.example" for row in rows)
