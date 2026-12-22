"""Tests for tools/ogk_admin.py (operator CLI). Owner: SV-Server · Task: T-050, T-085."""

from __future__ import annotations

import importlib.util
import io
import os
import pathlib
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.infra.models import AuditLog, Base, Child, Device, Parent, PasswordReset, SignupRequest
from pydantic import ValidationError
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

_PATH = pathlib.Path(__file__).resolve().parents[1] / "ogk_admin.py"
_spec = importlib.util.spec_from_file_location("ogk_admin", _PATH)
assert _spec and _spec.loader
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

EMAIL = "lan@ogk.example"
LOOKUP_KEY = os.urandom(32)


def _key(path: pathlib.Path, raw: bytes) -> str:
    path.write_bytes(raw)
    path.chmod(0o600)
    return str(path)


@pytest.fixture
def database(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    """A schema + one family, and the server environment the CLI reads (as under ``sudo -u ogk``)."""
    path = tmp_path / "ogk.db"
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    with Session(engine) as session, session.begin():
        parent = Parent(
            email_enc=EMAIL,
            email_hash=EmailHasher(LOOKUP_KEY).hash(EMAIL),
            pw_hash="$argon2id$secret-hash",  # pragma: allowlist secret
            account_name_enc="Mẹ",
            failed_logins=4,
        )
        session.add(parent)
        session.flush()
        child = Child(parent_id=parent.id, display_name_enc="An", birth_year_enc="2016")
        session.add(child)
        session.flush()
        session.add(
            Device(parent_id=parent.id, fingerprint_hash="f" * 64, agent_pubkey=b"k" * 32, hostname_enc="AN-PC")
        )
    engine.dispose()
    env = {
        "OGK_DATABASE_URL": f"sqlite+aiosqlite:///{path}",
        "OGK_TOKEN_KEY_FILE": _key(tmp_path / "t.key", Ed25519PrivateKey.generate().private_bytes_raw()),
        "OGK_TOKEN_KID": "tok-2026-12",
        "OGK_POLICY_KEY_FILE": _key(tmp_path / "p.key", Ed25519PrivateKey.generate().private_bytes_raw()),
        "OGK_POLICY_KID": "srv-2026-12",
        "OGK_LOOKUP_KEY_FILE": _key(tmp_path / "l.key", LOOKUP_KEY),
        "OGK_DATA_KEY_FILE": _key(tmp_path / "d.key", os.urandom(32)),
        "OGK_PUBLIC_ORIGIN": "https://ogk.example",
        "SUDO_USER": "alice",
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return path


def _rows(path: pathlib.Path, model: type) -> list:  # type: ignore[type-arg]
    engine = create_engine(f"sqlite:///{path}")
    with Session(engine) as session:
        rows = list(session.scalars(select(model)).all())
    engine.dispose()
    return rows


def test_list_devices_prints_id_status_last_seen(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    (device,) = _rows(database, Device)
    assert tool.main(["list-devices"]) == 0
    assert capsys.readouterr().out == f"{device.id}  active  -\n"


def test_revoke_device(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    (device,) = _rows(database, Device)
    assert tool.main(["revoke-device", str(device.id)]) == 0
    assert tool.main(["revoke-device", str(device.id)]) == 0
    out = capsys.readouterr().out
    assert (
        out
        == f"revoked {device.id} (the server refuses it within 30 s and closes its open WebSocket within 30 s)\nno active device {device.id}\n"
    )
    assert [d.status for d in _rows(database, Device)] == ["revoked"]
    (row,) = _rows(database, AuditLog)
    assert (row.action, row.new_value) == ("device.revoked", {"via": "cli", "operator": "alice"})


def test_unlock_parent(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert tool.main(["unlock-parent"], stdin=io.StringIO(EMAIL + "\n")) == 0
    assert [p.failed_logins for p in _rows(database, Parent)] == [0]
    assert [r.action for r in _rows(database, AuditLog)] == ["account.unlocked"]


def test_unlock_of_an_unknown_email_prints_the_same_line(
    database: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tool.main(["unlock-parent"], stdin=io.StringIO(EMAIL + "\n"))
    known = capsys.readouterr().out
    tool.main(["unlock-parent"], stdin=io.StringIO("nobody@ogk.example\n"))
    assert capsys.readouterr().out == known


def test_cli_prints_no_secrets(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    (device,) = _rows(database, Device)
    (parent,) = _rows(database, Parent)
    tool.main(["list-devices"])
    tool.main(["unlock-parent"], stdin=io.StringIO(EMAIL + "\n"))
    tool.main(["revoke-device", str(device.id)])
    tool.main(["reset-limit"], stdin=io.StringIO(EMAIL + "\n"))
    captured = capsys.readouterr()
    printed = captured.out + captured.err
    for secret in (EMAIL, parent.email_hash, parent.pw_hash, "AN-PC", "An", "Mẹ", str(parent.id)):
        assert secret not in printed


BAD_ARGV = [
    [],
    ["revoke-device"],
    ["revoke-device", "nope"],
    ["unlock-parent", "--email", EMAIL],
    ["reset-limit", "--email", EMAIL],
    ["reset-limit", EMAIL],
    ["admin"],
]


@pytest.mark.parametrize("argv", BAD_ARGV)
def test_bad_arguments(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        tool.main(argv)
    assert caught.value.code == 2


def test_refuses_to_run_without_the_server_environment(database: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OGK_LOOKUP_KEY_FILE")
    with pytest.raises(ValidationError, match="lookup_key_file"):
        tool.main(["list-devices"])


def test_f5_unlock_parent_takes_the_email_on_stdin_not_argv(
    database: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Privacy review: a command-line argument lands in the sudo log, ``ps`` and shell history, so the
    parent's email is read from standard input instead (no prompt when stdin is not a terminal)."""
    with pytest.raises(SystemExit) as caught:
        tool.main(["unlock-parent", EMAIL])
    assert caught.value.code == 2
    assert tool.main(["unlock-parent"], stdin=io.StringIO("  " + EMAIL + "  \n")) == 0
    assert [p.failed_logins for p in _rows(database, Parent)] == [0]
    assert EMAIL not in capsys.readouterr().out


def test_unlock_parent_with_no_email_on_stdin_fails(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert tool.main(["unlock-parent"], stdin=io.StringIO("")) == 2
    assert [r.action for r in _rows(database, AuditLog)] == []


def _add(path: pathlib.Path, *rows: object) -> None:
    engine = create_engine(f"sqlite:///{path}")
    with Session(engine) as session, session.begin():
        session.add_all(rows)
    engine.dispose()


def test_cli_reset_limit_clears_counters_keeps_live_link(
    database: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (parent,) = _rows(database, Parent)
    now = datetime.now(UTC)  # the CLI runs on the system clock
    spent = [
        PasswordReset(
            parent_id=parent.id,
            token_hash=f"{n:064x}",
            created_at=now - timedelta(hours=2, minutes=n),
            expires_at=now - timedelta(hours=1),
        )
        for n in range(20)
    ]
    live = PasswordReset(
        parent_id=parent.id, token_hash="f" * 64, created_at=now, expires_at=now + timedelta(minutes=5)
    )
    _add(database, *spent, live)
    assert tool.main(["reset-limit"], stdin=io.StringIO(EMAIL + "\n")) == 0
    assert [r.token_hash for r in _rows(database, PasswordReset)] == ["f" * 64]
    (row,) = _rows(database, AuditLog)
    assert (row.action, row.target, row.new_value) == (
        "account.mail_limits_reset",
        f"parent:{parent.id}",
        {"via": "cli", "operator": "alice"},
    )


def test_cli_reset_limit_signup_address(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    email_hash = EmailHasher(LOOKUP_KEY).hash("new@ogk.example")
    now = datetime.now(UTC)
    old = now - timedelta(hours=2)
    _add(
        database,
        SignupRequest(
            email_hash=email_hash, locale="vi", token_hash="a" * 64, created_at=old, expires_at=now, used_at=old
        ),
    )
    tool.main(["reset-limit"], stdin=io.StringIO(EMAIL + "\n"))
    known = capsys.readouterr().out
    assert tool.main(["reset-limit"], stdin=io.StringIO("New@ogk.example\n")) == 0
    assert capsys.readouterr().out == known  # the same line: the CLI does not confirm an account
    assert _rows(database, SignupRequest) == []
    assert [r.target for r in _rows(database, AuditLog)] == [f"parent:{_rows(database, Parent)[0].id}", "mail:signup"]


def test_cli_reset_limit_with_no_email_on_stdin_fails(database: pathlib.Path) -> None:
    assert tool.main(["reset-limit"], stdin=io.StringIO("\n")) == 2
    assert _rows(database, AuditLog) == []
