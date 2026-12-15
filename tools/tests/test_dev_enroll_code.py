"""Tests for tools/dev_enroll_code.py (dev-only pairing code). Owner: SV-Server · Task: T-011."""

from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import re
import uuid

import pytest
from ogk_core.protocol.messages import normalize_enroll_code
from ogk_server.infra.models import Base, Child, EnrollCode, Parent
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

_PATH = pathlib.Path(__file__).resolve().parents[1] / "dev_enroll_code.py"
_spec = importlib.util.spec_from_file_location("dev_enroll_code", _PATH)
assert _spec and _spec.loader
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

CODE = re.compile(
    r"Pairing code: ([0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4})\b"
)  # anchored: a UUID like …-4652-1234-… also looks like a code


@pytest.fixture
def database(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    """A migrated-schema SQLite file that the tool finds through OGK_DATABASE_URL."""
    path = tmp_path / "ogk.db"
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    engine.dispose()
    monkeypatch.setenv("OGK_DATABASE_URL", f"sqlite+aiosqlite:///{path}")
    monkeypatch.delenv("OGK_ENV", raising=False)
    return path


def _rows(path: pathlib.Path, model: type) -> list:  # type: ignore[type-arg]
    engine = create_engine(f"sqlite:///{path}")
    with Session(engine) as session:
        rows = list(session.scalars(select(model)).all())
    engine.dispose()
    return rows


def _printed_code(out: str) -> str:
    match = CODE.search(out)
    assert match, out
    return match.group(1)


def test_demo_creates_a_family_and_prints_a_working_code(
    database: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert tool.main(["--demo"]) == 0
    code = _printed_code(capsys.readouterr().out)
    (child,) = _rows(database, Child)
    (row,) = _rows(database, EnrollCode)
    assert row.child_id == child.id
    assert row.code_hash == hashlib.sha256(normalize_enroll_code(code).encode()).hexdigest()


def test_demo_reuses_the_same_family(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Running it before every demo attempt must not pile up parents and children."""
    assert tool.main(["--demo"]) == 0
    assert tool.main(["--demo"]) == 0
    first, second = CODE.findall(capsys.readouterr().out)
    assert first != second
    assert (len(_rows(database, Parent)), len(_rows(database, Child)), len(_rows(database, EnrollCode))) == (1, 1, 2)


def test_demo_data_uses_a_reserved_domain(database: pathlib.Path) -> None:
    """Forbidden list 5: test data only on *.example / *.test / *.invalid."""
    assert "ogk.example" in tool.DEMO_EMAIL
    tool.main(["--demo"])
    (parent,) = _rows(database, Parent)
    assert parent.email_hash == hashlib.sha256(tool.DEMO_EMAIL.encode()).hexdigest()


def test_code_for_an_existing_child_is_issued_by_its_parent(
    database: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tool.main(["--demo"])
    (child,) = _rows(database, Child)
    capsys.readouterr()
    assert tool.main(["--child", str(child.id)]) == 0
    assert _printed_code(capsys.readouterr().out)
    assert len(_rows(database, EnrollCode)) == 2


def test_unknown_child_is_an_error(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert tool.main(["--child", str(uuid.uuid4())]) == 1
    assert "no child" in capsys.readouterr().err
    assert _rows(database, EnrollCode) == []


def test_refuses_to_run_in_production(
    database: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Real codes come from the parent's dashboard (T-050), never from a shell on the server."""
    monkeypatch.setenv("OGK_ENV", "prod")
    assert tool.main(["--demo"]) == 2
    assert "prod" in capsys.readouterr().err
    assert _rows(database, Parent) == []


@pytest.mark.parametrize("argv", [[], ["--demo", "--child", str(uuid.uuid4())], ["--child", "not-a-uuid"]])
def test_needs_exactly_one_valid_target(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        tool.main(argv)
    assert caught.value.code == 2


# --- which database (a CLI and a server on different files is the classic "404" mistake) ------


def test_output_names_the_database_file(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert tool.main(["--demo"]) == 0
    out = capsys.readouterr().out
    assert f"db: {database.resolve()}" in out


def test_warns_when_falling_back_to_the_default_database(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without OGK_DATABASE_URL the CLI writes ./ogk.db, which the server probably does not read."""
    engine = create_engine(f"sqlite:///{tmp_path / 'ogk.db'}")
    Base.metadata.create_all(engine)
    engine.dispose()
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OGK_DATABASE_URL", raising=False)
    monkeypatch.delenv("OGK_ENV", raising=False)
    assert tool.main(["--demo"]) == 0
    captured = capsys.readouterr()
    assert "OGK_DATABASE_URL" in captured.err and "./ogk.db" in captured.err
    assert f"db: {(tmp_path / 'ogk.db').resolve()}" in captured.out


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        ("sqlite+aiosqlite:////srv/ogk/ogk.db", str(pathlib.Path("/srv/ogk/ogk.db").resolve())),  # D:\srv\… on Windows
        (
            "postgresql+asyncpg://ogk:s3cret-pw@db.test:5432/ogk",  # pragma: allowlist secret (fake, to test masking)
            "postgresql+asyncpg://ogk:***@db.test:5432/ogk",
        ),
    ],
)
def test_database_description_never_shows_a_password(url: str, shown: str) -> None:
    assert tool.describe_database(url) == shown
