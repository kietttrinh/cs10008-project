"""Tests for tools/dev_enroll_code.py (dev-only pairing code, demo policy). Owner: SV-Server · Task: T-011, T-012."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import pathlib
import re
import uuid
from datetime import UTC, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import verify
from ogk_core.domain.policy_parser import parse_policy_body
from ogk_core.protocol.messages import SignedEnvelope, normalize_enroll_code
from ogk_server.infra.models import Base, Child, EnrollCode, Parent, Policy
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


# --- --demo-policy (T-012): a signed policy for the VM demo, before the dashboard (T-020) ------

POLICY_KID = "srv-2026-12"


@pytest.fixture
def policy_key(database: pathlib.Path, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Ed25519PrivateKey:
    """The server's settings, as on the demo VM: the tool signs with the key the agents pinned."""
    keys = {}
    for name in ("token", "policy"):
        key = Ed25519PrivateKey.generate()
        path = tmp_path / f"{name}.key"
        path.write_bytes(key.private_bytes_raw())
        path.chmod(0o600)
        monkeypatch.setenv(f"OGK_{name.upper()}_KEY_FILE", str(path))
        keys[name] = key
    monkeypatch.setenv("OGK_TOKEN_KID", "tok-2026-12")
    monkeypatch.setenv("OGK_POLICY_KID", POLICY_KID)
    monkeypatch.setenv("OGK_ENV", "dev")  # --demo-policy runs only on a dev server
    return keys["policy"]


def _envelope(row: Policy) -> SignedEnvelope:
    return SignedEnvelope(body=row.body, kid=row.kid, sig=base64.b64encode(row.signature).decode())


def test_demo_policy_is_signed_with_the_server_policy_key(
    database: pathlib.Path, policy_key: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    """What the agent will do with it: verify with the pinned key, then parse."""
    assert tool.main(["--demo-policy"]) == 0
    (row,) = _rows(database, Policy)
    (child,) = _rows(database, Child)
    (parent,) = _rows(database, Parent)
    policy = parse_policy_body(verify({POLICY_KID: policy_key.public_key()}, _envelope(row)))
    assert (row.version, policy.version, policy.child_id) == (1, 1, str(child.id))
    assert row.created_by == parent.id
    assert row.body["set_by"]["display"] == tool.DEMO_PARENT_DISPLAY
    assert row.expires_at - row.issued_at == timedelta(days=7)
    assert row.issued_at.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z") == row.body["issued_at"]
    assert f"Demo policy v1 for child {child.id}" in capsys.readouterr().out


def test_demo_policy_again_publishes_the_next_version(
    database: pathlib.Path, policy_key: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    """Running it again during the demo shows the agent picking up a newer policy (200, then 304)."""
    assert tool.main(["--demo-policy"]) == 0
    assert tool.main(["--demo-policy"]) == 0
    assert sorted(row.version for row in _rows(database, Policy)) == [1, 2]
    assert "Demo policy v2" in capsys.readouterr().out


def test_demo_policy_goes_to_the_paired_demo_child(database: pathlib.Path, policy_key: Ed25519PrivateKey) -> None:
    assert tool.main(["--demo"]) == 0
    assert tool.main(["--demo-policy"]) == 0
    (code,) = _rows(database, EnrollCode)
    (policy,) = _rows(database, Policy)
    assert policy.child_id == code.child_id
    assert len(_rows(database, Child)) == 1


def test_demo_policy_uses_reserved_domains_only(database: pathlib.Path, policy_key: Ed25519PrivateKey) -> None:
    """Forbidden list 5: no real domain in test or demo data."""
    tool.main(["--demo-policy"])
    (row,) = _rows(database, Policy)
    suffixes = [domain["suffix"] for domain in row.body["domains"]]
    assert suffixes and all(s.endswith((".example", ".test", ".invalid")) for s in suffixes)


def test_demo_policy_needs_the_server_key_settings(
    database: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without the server's key the agent could not verify the policy: refuse instead of inventing one."""
    monkeypatch.setenv("OGK_ENV", "dev")
    for name in ("OGK_TOKEN_KEY_FILE", "OGK_TOKEN_KID", "OGK_POLICY_KEY_FILE", "OGK_POLICY_KID"):
        monkeypatch.delenv(name, raising=False)
    assert tool.main(["--demo-policy"]) == 2
    assert "OGK_POLICY_KEY_FILE" in capsys.readouterr().err
    assert _rows(database, Policy) == []


def test_demo_policy_refuses_to_run_in_production(
    database: pathlib.Path, policy_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OGK_ENV", "prod")
    assert tool.main(["--demo-policy"]) == 2
    assert _rows(database, Policy) == []


@pytest.mark.parametrize("env", [None, "", "staging", "DEV"], ids=["unset", "empty", "staging", "upper-case"])
def test_demo_policy_refused_without_ogk_env_dev(
    database: pathlib.Path,
    policy_key: Ed25519PrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    env: str | None,
) -> None:
    """Fail closed (review T-012 sec #4): the server's real key must not sign demo data by accident.

    The server treats anything but ``OGK_ENV=dev`` as production (05 §3.1), and so does this flag.
    """
    if env is None:
        monkeypatch.delenv("OGK_ENV", raising=False)
    else:
        monkeypatch.setenv("OGK_ENV", env)
    assert tool.main(["--demo-policy"]) == 2
    assert "OGK_ENV=dev" in capsys.readouterr().err
    assert _rows(database, Policy) == []
