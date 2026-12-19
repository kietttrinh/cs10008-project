"""catalog_loader: strict reading of data/categories.csv and data/nt6_allowlist.json (F2.4, NT6).

Owner: SV-Server · Task: T-032
"""

from __future__ import annotations

from pathlib import Path

import pytest
from ogk_server.infra.catalog_loader import CatalogError, load_catalog, load_nt6

REPO = Path(__file__).resolve().parents[4]
HEADER = "domain_or_exe,category,age_preset_6_11\n"


def _csv(tmp_path: Path, body: str, header: str = HEADER, encoding: str = "utf-8", newline: str = "\n") -> Path:
    path = tmp_path / "categories.csv"
    path.write_bytes((header + body).replace("\n", newline).encode(encoding))
    return path


def test_f2_4_catalog_file_loads() -> None:
    catalog = load_catalog(REPO / "data" / "categories.csv")
    assert catalog.entries  # the real file; "≥ 200 rows" is T-034's test


def test_f2_4_rows_become_domain_and_app_entries(tmp_path: Path) -> None:
    path = _csv(
        tmp_path, "# a comment\nWiki.Example.,education,allow\nGame.EXE,games,limit\n\nchat.example,social,block\n"
    )
    catalog = load_catalog(path)
    assert [(e.key, e.kind, e.category, e.verdict) for e in catalog.entries] == [
        ("wiki.example", "domain", "education", "allow"),
        ("game.exe", "app", "games", "limit"),
        ("chat.example", "domain", "social", "block"),
    ]


def test_f2_4_a_bom_and_crlf_are_accepted(tmp_path: Path) -> None:
    path = _csv(tmp_path, "wiki.example,education,allow\n", encoding="utf-8-sig", newline="\r\n")
    assert [e.key for e in load_catalog(path).entries] == ["wiki.example"]


@pytest.mark.parametrize(
    ("body", "line"),
    [
        ("x.example,cooking,allow\n", 2),  # unknown category
        ("x.example,games,maybe\n", 2),  # unknown verdict
        ("bad host.example,games,limit\n", 2),  # fails HOSTNAME_PATTERN
        ("a/b.exe,games,limit\n", 2),  # a path in an exe name
        ("ok.example,games,limit\n# c\nok.example,games,block\n", 4),  # duplicate key
        ("OK.exe,games,limit\nok.EXE,games,block\n", 3),  # duplicate, case-folded
        ("x.example,games\n", 2),  # too few columns
        ("x.example,games,limit,extra\n", 2),  # too many columns
    ],
)
def test_f2_4_catalog_rejects_bad_rows(tmp_path: Path, body: str, line: int) -> None:
    with pytest.raises(CatalogError) as raised:
        load_catalog(_csv(tmp_path, body))
    assert str(raised.value) == f"categories.csv line {line}"  # names the line only, never the content


def test_f2_4_catalog_rejects_a_wrong_header(tmp_path: Path) -> None:
    with pytest.raises(CatalogError) as raised:
        load_catalog(_csv(tmp_path, "x.example,games,limit\n", header="domain,category,verdict\n"))
    assert str(raised.value) == "categories.csv line 1"


def test_nt6_file_loads_and_normalises(tmp_path: Path) -> None:
    path = tmp_path / "nt6.json"
    path.write_text('{"_comment": "x", "domains": ["MOET.gov.vn.", "ogk.lan"]}', encoding="utf-8")
    assert load_nt6(path).suffixes == frozenset({"moet.gov.vn", "ogk.lan"})
    assert load_nt6(REPO / "data" / "nt6_allowlist.json").suffixes  # the real file


@pytest.mark.parametrize("text", ['{"domains": ["bad host"]}', '{"domains": "moet.gov.vn"}', "[]", "not json"])
def test_nt6_file_rejects_bad_content(tmp_path: Path, text: str) -> None:
    path = tmp_path / "nt6.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(CatalogError):
        load_nt6(path)


def test_f2_4_catalog_over_limit_refuses_to_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ogk_server.infra.catalog_loader.MAX_CATALOG_DOMAINS", 2)
    with pytest.raises(CatalogError, match="too many rows"):
        load_catalog(_csv(tmp_path, "a.example,games,limit\nb.example,games,limit\nc.example,games,limit\n"))
    monkeypatch.setattr("ogk_server.infra.catalog_loader.MAX_CATALOG_APPS", 1)
    with pytest.raises(CatalogError, match="too many rows"):
        load_catalog(_csv(tmp_path, "a.exe,games,limit\nb.exe,games,limit\n"))
