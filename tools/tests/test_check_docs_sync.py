"""Tests for tools/guards/check_docs_sync.py. Owner: SV-Server · Task: docs/en mirror."""

import importlib.util
import pathlib

import pytest

_PATH = pathlib.Path(__file__).resolve().parents[1] / "guards" / "check_docs_sync.py"
_spec = importlib.util.spec_from_file_location("check_docs_sync", _PATH)
assert _spec and _spec.loader
cds = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cds)


@pytest.fixture
def repo(tmp_path: pathlib.Path) -> pathlib.Path:
    (tmp_path / "docs/adr").mkdir(parents=True)
    (tmp_path / "docs/specs").mkdir(parents=True)
    (tmp_path / "docs/01_PDD.md").write_text("# 01 — Tài liệu\n", encoding="utf-8")
    (tmp_path / "docs/adr/0001-x.md").write_text("# ADR-0001: Quyết định\n", encoding="utf-8")
    (tmp_path / "docs/specs/TEMPLATE.md").write_text("# SPEC\n", encoding="utf-8")
    (tmp_path / "docs/specs/T-030.md").write_text("# per-task spec, not mirrored\n", encoding="utf-8")
    (tmp_path / "PRIVACY.md").write_text("# PRIVACY — dữ liệu\n", encoding="utf-8")
    return tmp_path


def write_mirrors(root: pathlib.Path) -> None:
    for src in cds.sources(root):
        mir = root / cds.mirror_of(src)
        mir.parent.mkdir(parents=True, exist_ok=True)
        mir.write_text("# English\n", encoding="utf-8")
        assert cds.fix_hash(root, cds.mirror_of(src)) is None


def run(root: pathlib.Path, *args: str) -> int:
    return cds.main(["--root", str(root), *args])


def test_mirror_paths():
    assert cds.mirror_of("docs/02_ARCHITECTURE.md") == "docs/en/02_ARCHITECTURE.md"
    assert cds.mirror_of("docs/adr/0002-x.md") == "docs/en/adr/0002-x.md"
    assert cds.mirror_of("PRIVACY.md") == "docs/en/PRIVACY.md"


def test_sources_exclude_per_task_specs_and_mirrors(repo):
    write_mirrors(repo)
    assert cds.sources(repo) == ["PRIVACY.md", "docs/01_PDD.md", "docs/adr/0001-x.md", "docs/specs/TEMPLATE.md"]


def test_missing_mirror_fails(repo, capsys):
    assert run(repo) == 1
    assert "docs/en/01_PDD.md is missing" in capsys.readouterr().err


def test_synced_mirrors_pass(repo, capsys):
    write_mirrors(repo)
    assert run(repo) == 0
    assert "check_docs_sync: OK (4 documents)" in capsys.readouterr().out


def test_header_format_is_exact(repo):
    write_mirrors(repo)
    first = (repo / "docs/en/PRIVACY.md").read_text(encoding="utf-8").splitlines()[0]
    h = cds.source_hash(repo / "PRIVACY.md")
    assert first == f"<!-- source: PRIVACY.md sha256: {h} — update this file whenever the source changes -->"


def test_changed_source_fails_until_hash_fixed(repo, capsys):
    write_mirrors(repo)
    (repo / "docs/01_PDD.md").write_text("# 01 — Tài liệu (sửa)\n", encoding="utf-8")
    assert run(repo) == 1
    assert "docs/en/01_PDD.md: out of date" in capsys.readouterr().err
    assert run(repo, "--fix-hash", "docs/en/01_PDD.md") == 0
    assert run(repo) == 0
    body = (repo / "docs/en/01_PDD.md").read_text(encoding="utf-8").splitlines()
    assert body[1] == "# English" and len(body) == 2  # header replaced in place, body untouched


def test_missing_or_wrong_header_fails(repo, capsys):
    write_mirrors(repo)
    (repo / "docs/en/adr/0001-x.md").write_text("# no header\n", encoding="utf-8")
    good = (repo / "docs/en/PRIVACY.md").read_text(encoding="utf-8")
    (repo / "docs/en/PRIVACY.md").write_text(good.replace("source: PRIVACY.md", "source: docs/x.md"), "utf-8")
    assert run(repo) == 1
    err = capsys.readouterr().err
    assert "docs/en/adr/0001-x.md: first line must be" in err
    assert "docs/en/PRIVACY.md: header points to 'docs/x.md'" in err


def test_crlf_source_has_same_hash(repo):
    # write bytes explicitly: write_text() would already emit CRLF on Windows
    src = repo / "PRIVACY.md"
    src.write_bytes(b"# PRIVACY\nline\n")
    lf = cds.source_hash(src)
    src.write_bytes(b"# PRIVACY\r\nline\r\n")
    assert cds.source_hash(src) == lf


def test_fix_hash_rejects_unknown_path(repo):
    assert run(repo, "--fix-hash", "docs/en/nope.md") == 1
