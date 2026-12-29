"""Tests for tools/ogk_admin.py (operator CLI). Owner: SV-Server · Task: T-046, T-050, T-085."""

from __future__ import annotations

import asyncio
import importlib.util
import io
import os
import pathlib
from datetime import UTC, date, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_server.application.ports import RETENTION_PRUNED, Actor, EncryptedColumn
from ogk_server.application.retention import STEPS, ApplyRetention
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.infra.audit import SqlAuditRepo
from ogk_server.infra.clock import FixedClock
from ogk_server.infra.db import Database
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.mail import FakeMailSender
from ogk_server.infra.models import (
    AUDIT_TRIGGERS_SQLITE,
    AuditLog,
    Base,
    Child,
    Device,
    DeviceProfile,
    Parent,
    ParentSession,
    PasswordReset,
    RecoveryCode,
    SignupRequest,
)
from ogk_server.infra.uow import SqlUnitOfWork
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


# --- verify-audit (T-047) -----------------------------------------------------------------------


def _two_audit_rows(database: pathlib.Path) -> None:
    """Two real rows written by the CLI itself (`device.revoked`, `account.unlocked`)."""
    (device,) = _rows(database, Device)
    assert tool.main(["revoke-device", str(device.id)]) == 0
    assert tool.main(["unlock-parent"], stdin=io.StringIO(EMAIL + "\n")) == 0


def _tamper(path: pathlib.Path, sql: str, restore: bool = True) -> None:
    """Rewrite history as someone with a shell would: drop the append-only triggers, edit, and put the
    triggers back to cover the tracks (``restore=False`` leaves them dropped)."""
    engine = create_engine(f"sqlite:///{path}")
    with engine.begin() as conn:
        conn.exec_driver_sql("DROP TRIGGER audit_log_no_update")
        conn.exec_driver_sql("DROP TRIGGER audit_log_no_delete")
        conn.exec_driver_sql(sql)
        for statement in AUDIT_TRIGGERS_SQLITE if restore else ():
            conn.exec_driver_sql(statement)
    engine.dispose()


def _verify_line(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    capsys.readouterr()
    code = tool.main(["verify-audit", *argv])
    return code, capsys.readouterr().out


def test_f4_4_cli_verify_ok(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _verify_line(capsys)
    assert (code, out) == (0, "audit chain OK: 0 rows\n")
    _two_audit_rows(database)
    first, last = _rows(database, AuditLog)
    code, out = _verify_line(capsys)
    assert code == 0
    ok, note = out.splitlines()
    assert ok == f"audit chain OK: 2 rows, seq {first.seq}-{last.seq}, last hash {last.hash.hex()}"
    seq, digest, day = note.removeprefix("anchor to note: ").split(":")
    assert (seq, digest) == (str(last.seq), last.hash.hex())
    assert abs(date.fromisoformat(day) - datetime.now(UTC).date()) <= timedelta(days=1)  # the server's UTC date


def test_f4_4_cli_verify_broken(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    _two_audit_rows(database)
    first, _ = _rows(database, AuditLog)
    _tamper(database, f"UPDATE audit_log SET new_value = '{{}}' WHERE seq = {first.seq}")
    code, out = _verify_line(capsys)
    assert (code, out) == (1, f"audit chain BROKEN at seq {first.seq}: hash_mismatch\n")


def test_f4_4_cli_verify_anchor(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    """An anchor noted earlier catches a rewritten suffix and a cut tail, which no chain can see by itself."""
    _two_audit_rows(database)
    _, last = _rows(database, AuditLog)
    anchor = f"{last.seq}:{last.hash.hex()}"
    code, out = _verify_line(capsys, "--anchor", anchor)
    assert (code, out.splitlines()[-1]) == (0, f"anchor OK at seq {last.seq}")
    # a cut tail: the anchored row is gone, the shorter chain is still consistent
    _tamper(database, f"DELETE FROM audit_log WHERE seq = {last.seq}")
    code, out = _verify_line(capsys)
    assert code == 0
    code, out = _verify_line(capsys, "--anchor", anchor)
    assert (code, out.splitlines()[-1]) == (1, f"anchor mismatch at seq {last.seq}")


def test_f4_4_cli_verify_anchor_with_another_hash(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    _two_audit_rows(database)
    _, last = _rows(database, AuditLog)
    code, out = _verify_line(capsys, "--anchor", f"{last.seq}:{'ab' * 32}")
    assert (code, out.splitlines()[-1]) == (1, f"anchor mismatch at seq {last.seq}")


@pytest.mark.parametrize(
    "anchor",
    [
        "", "5", "5:", "x:" + "ab" * 32, "0:" + "ab" * 32, "5:" + "zz" * 32, "5:abcd",
        "5:" + "ab" * 32 + ":", "5:" + "ab" * 32 + ":2026-13-01", "5:" + "ab" * 32 + ":yesterday",
    ],
)  # fmt: skip
def test_f4_4_cli_verify_malformed_anchor_is_a_usage_error(anchor: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        tool.main(["verify-audit", "--anchor", anchor])
    assert caught.value.code == 2
    assert "usage" in capsys.readouterr().err.lower()


def test_f4_4_cli_verify_prints_no_row_data(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    """The operator gets counts, sequence numbers and hashes, never a family's data (T-085 §3.10 item 2)."""
    _two_audit_rows(database)
    rows = _rows(database, AuditLog)
    _, out = _verify_line(capsys)
    _tamper(database, f"UPDATE audit_log SET ip = '203.0.113.9' WHERE seq = {rows[0].seq}")
    _, broken = _verify_line(capsys)
    for printed in (out, broken):
        for row in rows:
            for secret in (row.action, row.target, str(row.actor_id), "alice", "203.0.113.9", "cli"):
                assert secret not in printed
    assert [r.action for r in _rows(database, AuditLog)] == ["device.revoked", "account.unlocked"]  # wrote nothing


@pytest.mark.parametrize(
    "value",
    ["new_value = '{\"m\": 1.5}'", "new_value = 'not json {'", "ts = 'yesterday-ish'"],
    ids=["float", "not_json", "garbage_ts"],
)
def test_f4_4_cli_verify_reports_a_row_it_cannot_read(
    database: pathlib.Path, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    """A hand-edited value is one ``hash_mismatch`` line: no traceback, the value never echoed (review #138 item 5)."""
    _two_audit_rows(database)
    first, _ = _rows(database, AuditLog)
    _tamper(database, f"UPDATE audit_log SET {value} WHERE seq = {first.seq}")
    code = tool.main(["verify-audit"])
    out, err = capsys.readouterr()
    assert (code, out.splitlines()[-1]) == (1, f"audit chain BROKEN at seq {first.seq}: hash_mismatch")
    for echoed in ("1.5", "not json", "yesterday-ish", "Traceback"):
        assert echoed not in out + err


def test_f4_4_cli_verify_reports_a_dropped_trigger(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    """An intact chain with an append-only trigger gone still exits 1 and names the trigger (review #138)."""
    _two_audit_rows(database)
    _tamper(database, "SELECT 1", restore=False)  # drops both triggers, changes no row
    code, out = _verify_line(capsys)
    assert code == 1
    assert out.splitlines()[0].startswith("audit chain OK: 2 rows")
    assert out.splitlines()[-1] == "append-only triggers MISSING: audit_log_no_delete, audit_log_no_update"


# --- reset-limit (T-085) -------------------------------------------------------------------------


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


# --- verify-audit after the 1-year retention (T-046 D3) -----------------------------------------


async def _pruned_log(database: pathlib.Path) -> str:
    """A row ~400 days old (its ``seq:hash:date`` noted then), one of today, then the retention round."""
    now = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)
    db = Database(f"sqlite+aiosqlite:///{database}")
    try:
        for at in (now - timedelta(days=400), now):
            async with db.sessions() as session, session.begin():
                await SqlAuditRepo(session, FixedClock(at)).append(Actor.system(), None, "test.row", "system:t")
        async with db.sessions() as session:
            old = (await session.scalars(select(AuditLog).order_by(AuditLog.seq).limit(1))).one()
            anchor = f"{old.seq}:{old.hash.hex()}:{old.ts.date().isoformat()}"
        clock = FixedClock(now)
        await ApplyRetention(SqlUnitOfWork(db.sessions, clock), clock, steps=(("audit", dict(STEPS)["audit"]),))()
    finally:
        await db.dispose()
    return anchor


def test_f4_4_cli_verify_anchor_pruned_by_retention(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    anchor = asyncio.run(_pruned_log(database))
    code, out = _verify_line(capsys, "--anchor", anchor)
    assert out.splitlines()[0].startswith("audit chain OK: 2 rows")  # today's row + the anchor row
    assert (code, out.splitlines()[-1]) == (0, f"anchor pruned by retention at seq {anchor.split(':')[0]}")


def test_f4_4_cli_verify_pruned_needs_the_noted_date(
    database: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without the date kept outside the server, a missing anchor row is a mismatch (security review M2)."""
    anchor = asyncio.run(_pruned_log(database)).rsplit(":", 1)[0]
    code, out = _verify_line(capsys, "--anchor", anchor)
    assert (code, out.splitlines()[-1]) == (1, f"anchor mismatch at seq {anchor.split(':')[0]}")


async def _forge_prune(database: pathlib.Path, through_seq: int) -> None:
    db = Database(f"sqlite+aiosqlite:///{database}")
    try:
        async with db.sessions() as session, session.begin():
            new = {"through_seq": through_seq, "through_hash": "00" * 32, "rows": 0}  # keeps the chain intact
            await SqlAuditRepo(session, FixedClock(datetime.now(UTC))).append(
                Actor.system(), None, RETENTION_PRUNED, "system:audit", new=new
            )
    finally:
        await db.dispose()


def test_f4_4_cli_verify_forged_prune_row_does_not_hide_a_cut_tail(
    database: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Security review M2: someone who can drop the triggers cuts the anchored row and appends a chained
    ``audit.retention_pruned`` row; a recent anchor date still reports the mismatch."""
    _two_audit_rows(database)
    _, last = _rows(database, AuditLog)
    code, out = _verify_line(capsys)
    anchor = out.splitlines()[-1].removeprefix("anchor to note: ")
    _tamper(database, f"DELETE FROM audit_log WHERE seq = {last.seq}")
    asyncio.run(_forge_prune(database, last.seq))
    code, out = _verify_line(capsys, "--anchor", anchor)
    assert out.splitlines()[0].startswith("audit chain OK")  # the forged row is chained: only the anchor sees it
    assert (code, out.splitlines()[-1]) == (1, f"anchor mismatch at seq {last.seq}")


# --- delete-account (T-046, T-085 §3.10 item 2) -------------------------------------------------


def _bind(database: pathlib.Path) -> None:
    """The fixture's PC serves the fixture's child, as a paired PC does."""
    (device,) = _rows(database, Device)
    (child,) = _rows(database, Child)
    engine = create_engine(f"sqlite:///{database}")
    with Session(engine) as session, session.begin():
        session.add(DeviceProfile(device_id=device.id, child_id=child.id, pc_number=1))
    engine.dispose()


def _delete(capsys: pytest.CaptureFixture[str], *argv: str, email: str = EMAIL) -> tuple[int, str]:
    capsys.readouterr()
    code = tool.main(["delete-account", *argv], stdin=io.StringIO(email + "\n"))
    return code, capsys.readouterr().out


def test_f5_cli_delete_account_dry_run(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    _bind(database)
    code, out = _delete(capsys)
    assert code == 0
    assert out.splitlines() == [
        "account: 1 children, 1 devices, 1 still active",
        "nothing changed: run again with --yes to delete this account",
    ]
    assert _rows(database, Parent)[0].deletion_requested_at is None


def test_f5_cli_delete_account_phase_one(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    _bind(database)
    (device,) = _rows(database, Device)
    code, out = _delete(capsys, "--yes")
    assert code == 0
    assert out.splitlines() == [
        "account: 1 children, 1 devices, 1 still active",
        "deletion requested: waiting for 1 devices to clean up",
        "the family's data is erased",
        f"waiting  {device.id}",
    ]
    assert _rows(database, Parent)[0].deletion_requested_at is not None
    audit, erased = _rows(database, AuditLog)
    assert (audit.action, audit.new_value) == (
        "account.deletion_requested",
        {"devices": 1, "via": "cli", "operator": "alice"},
    )
    assert erased.action == "account.data_erased"
    assert _rows(database, Child) == []
    assert _delete(capsys, "--yes") == (0, "no account to delete\n")  # the email finds nothing any more


def test_f5_cli_delete_account_unknown_email(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _delete(capsys, "--yes", email="nobody@ogk.example") == (0, "no account to delete\n")
    assert _rows(database, AuditLog) == []


def test_f5_cli_delete_account_takes_the_email_on_stdin(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        tool.main(["delete-account", EMAIL])  # no positional email: it would land in ps and the sudo log
    assert tool.main(["delete-account"], stdin=io.StringIO("")) == 2


def test_f5_delete_account_output_has_no_pii(database: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    _bind(database)
    _, dry = _delete(capsys)
    _, done = _delete(capsys, "--yes")
    _, again = _delete(capsys, "--yes")
    out = dry + done + again
    for secret in (EMAIL, "AN-PC", "An", "Mẹ", EmailHasher(LOOKUP_KEY).hash(EMAIL)):
        assert secret not in out


# --- disable-totp (T-099) -----------------------------------------------------------------------


@pytest.fixture
def totp_on(database: pathlib.Path) -> pathlib.Path:
    """TOTP on and locked, a recovery code, a session and a pending second step."""
    (parent,) = _rows(database, Parent)
    cipher = AesGcmFieldCipher(pathlib.Path(os.environ["OGK_DATA_KEY_FILE"]).read_bytes())
    later = datetime.now(UTC) + timedelta(minutes=5)
    engine = create_engine(f"sqlite:///{database}")
    with Session(engine) as session, session.begin():
        row = session.get_one(Parent, parent.id)
        row.email_enc = cipher.encrypt(EncryptedColumn.PARENT_EMAIL, parent.id, EMAIL)
        row.totp_secret_enc = "sealed"  # pragma: allowlist secret (placeholder)
        row.totp_enabled_at, row.totp_last_step, row.totp_locked_until = datetime.now(UTC), 5, later
        session.add(RecoveryCode(code_hash="c" * 64, parent_id=parent.id))
        for id_hash, pending in (("1" * 64, False), ("2" * 64, True)):
            session.add(
                ParentSession(
                    id_hash=id_hash, parent_id=parent.id, expires_at=later, csrf_secret="x", mfa_pending=pending
                )
            )
    engine.dispose()
    return database


def _disable(email: str = EMAIL) -> int:
    return int(tool.main(["disable-totp"], stdin=io.StringIO(email + "\n")))


@pytest.mark.parametrize("smtp", [True, False])
def test_cli_disable_totp(
    totp_on: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], smtp: bool
) -> None:
    mailer = FakeMailSender()
    monkeypatch.setattr(tool, "smtp_sender", lambda *_: mailer if smtp else None)
    (before,) = _rows(totp_on, Parent)
    assert _disable() == 0
    (after,) = _rows(totp_on, Parent)
    assert (after.totp_secret_enc, after.totp_enabled_at, after.totp_last_step, after.totp_locked_until) == (None,) * 4
    assert (after.pw_hash, after.failed_logins) == (before.pw_hash, 4)
    assert _rows(totp_on, RecoveryCode) == [] and _rows(totp_on, ParentSession) == []
    ((action, role, new),) = [(r.action, r.actor_role, r.new_value) for r in _rows(totp_on, AuditLog)]
    assert (action, role, new) == ("account.totp_disabled", "system", {"via": "cli", "operator": "alice"})
    assert [(m.to, m.purpose) for m in mailer.sent] == ([(EMAIL, "totp_disabled")] if smtp else [])
    out = capsys.readouterr().out
    assert ("NO mail was sent" in out) is not smtp
    assert EMAIL not in out and after.email_hash not in out


@pytest.mark.parametrize(
    ("host", "mailed"), [("smtp.gmail.com", False), ("SMTP.Gmail.com.", False), ("mail.ogk.test", True)]
)
def test_cli_disable_totp_never_mails_through_gmail(
    totp_on: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    host: str,
    mailed: bool,
) -> None:
    """The team's only third-party exception is signup and password-reset mail (CLAUDE.md, PRIVACY §2)."""
    mailer = FakeMailSender()
    monkeypatch.setattr(tool, "smtp_sender", lambda *_: mailer)
    monkeypatch.setenv("OGK_SMTP_HOST", host)
    monkeypatch.setenv("OGK_SMTP_FROM", "ogk@ogk.test")
    monkeypatch.setenv("OGK_OPERATOR_CONTACT", "0123")
    assert _disable() == 0
    assert _rows(totp_on, RecoveryCode) == []
    assert bool(mailer.sent) is mailed
    assert ("NO mail was sent" in capsys.readouterr().out) is not mailed


def test_cli_disable_totp_without_totp_changes_nothing(
    database: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _disable() == 1
    known = capsys.readouterr().out
    assert _disable("nobody@ogk.example") == 1
    assert capsys.readouterr().out == known
    assert _rows(database, AuditLog) == []


def test_cli_disable_totp_works_when_the_email_cannot_be_decrypted(
    totp_on: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tool, "smtp_sender", lambda *_: FakeMailSender())
    path = pathlib.Path(os.environ["OGK_DATA_KEY_FILE"])
    path.write_bytes(os.urandom(32))  # the old key is lost
    assert _disable() == 0
    assert "NO mail was sent" in capsys.readouterr().out
