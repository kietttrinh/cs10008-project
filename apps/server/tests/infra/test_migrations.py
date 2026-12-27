"""Alembic migrations build exactly the schema described by ``ogk_server.infra.models``.

Owner: SV-Server · Task: T-006, T-044, T-051, T-094, T-046
"""

from __future__ import annotations

import io
import os
import re
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from ogk_server.application.ports import EncryptedColumn, FieldDecryptError
from ogk_server.infra.db import SCHEMA_REVISION
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import AUDIT_TRIGGERS_POSTGRESQL, Base
from sqlalchemy import (
    Connection,
    Engine,
    Integer,
    LargeBinary,
    String,
    Uuid,
    column,
    create_engine,
    inspect,
    table,
    text,
)
from sqlalchemy.exc import IntegrityError

SERVER_DIR = Path(__file__).resolve().parents[2]
BEFORE_T044 = "2bdfe649c67d"  # pragma: allowlist secret (Alembic revision id: T-051, the one before T-044)


DATA_KEY = os.urandom(32)


@pytest.fixture
def db_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    url = f"sqlite:///{tmp_path / 'ogk_test.db'}"
    monkeypatch.setenv("OGK_DATABASE_URL", url)
    key = tmp_path / "data.key"  # the T-051 revision encrypts existing rows with the server's data key
    key.write_bytes(DATA_KEY)
    key.chmod(0o600)
    monkeypatch.setenv("OGK_DATA_KEY_FILE", str(key))
    return url


@pytest.fixture
def alembic_cfg(db_url: str) -> Config:
    cfg = Config(str(SERVER_DIR / "alembic.ini"))
    cfg.attributes["configure_logger"] = False  # keep pytest's logging setup intact
    return cfg


@pytest.fixture
def engine(db_url: str) -> Iterator[Engine]:
    eng = create_engine(db_url)
    yield eng
    eng.dispose()


def _tables(engine: Engine) -> set[str]:
    return set(inspect(engine).get_table_names()) - {"alembic_version"}


def test_single_head(alembic_cfg: Config) -> None:
    assert len(ScriptDirectory.from_config(alembic_cfg).get_heads()) == 1


def test_upgrade_head_creates_every_model_table(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, "head")
    assert _tables(engine) == set(Base.metadata.tables)


def test_models_and_migrations_do_not_drift(alembic_cfg: Config, engine: Engine) -> None:
    """Fails when someone edits models.py but forgets `alembic revision --autogenerate`."""
    command.upgrade(alembic_cfg, "head")
    with engine.connect() as conn:
        mc = MigrationContext.configure(conn, opts={"compare_type": True, "render_as_batch": True})
        diff = compare_metadata(mc, Base.metadata)
    assert diff == []


def test_downgrade_base_removes_everything_and_upgrade_again(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, "head")
    command.downgrade(alembic_cfg, "base")
    assert _tables(engine) == set()
    command.upgrade(alembic_cfg, "head")
    assert _tables(engine) == set(Base.metadata.tables)


def _ddl(engine: Engine) -> dict[str, list[str]]:
    """Schema as SQLite stores it: per table/index, its sorted parts (order- and layout-insensitive)."""
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name <> 'alembic_version'")
        ).all()
    return {name: _ddl_parts(sql) for name, sql in rows}


def _ddl_parts(sql: str) -> list[str]:
    """Split ``CREATE TABLE`` into its columns and constraints; keep other statements whole.

    Layout is not schema: ``ALTER TABLE … ADD COLUMN`` puts new columns on one line, and a table
    rebuilt by a batch migration gets a quoted name. Everything else (types, CHECKs, defaults,
    partial-index ``WHERE``) is still compared.
    """
    sql = re.sub(r'^CREATE TABLE "(\w+)"', r"CREATE TABLE \1", " ".join(sql.split()))
    if not sql.startswith("CREATE TABLE "):
        return [sql]
    head, _, body = sql.partition("(")
    parts, depth, current = [], 0, ""
    for char in body.removesuffix(")"):
        depth += {"(": 1, ")": -1}.get(char, 0)
        if char == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += char
    return [head.strip(), *sorted([*parts, current.strip()])]


def test_migration_ddl_equals_models_ddl(alembic_cfg: Config, engine: Engine, tmp_path: Path) -> None:
    """Catches what autogenerate cannot see (CHECK constraints, partial-index WHERE, server defaults)."""
    command.upgrade(alembic_cfg, "head")
    models_engine = create_engine(f"sqlite:///{tmp_path / 'models.db'}")
    Base.metadata.create_all(models_engine)
    try:
        assert _ddl(engine) == _ddl(models_engine)
    finally:
        models_engine.dispose()


def test_migration_renders_valid_postgresql(monkeypatch: pytest.MonkeyPatch) -> None:
    """docs/02 §2 plans PostgreSQL for production: the offline SQL must be valid there too.

    Up to the T-012 head: the T-051 revision encrypts rows, so it refuses offline mode.
    """
    monkeypatch.setenv("OGK_DATABASE_URL", "postgresql://ogk@localhost/ogk")
    out = io.StringIO()
    cfg = Config(str(SERVER_DIR / "alembic.ini"), output_buffer=out)
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, T012_HEAD, sql=True)
    sql = out.getvalue()
    assert "used BOOLEAN DEFAULT false NOT NULL" in sql  # not "DEFAULT 0" (rejected by PostgreSQL)
    assert "JSONB" in sql
    assert "WHERE status = 'active'" in sql  # partial unique index on device


def test_the_app_expects_the_current_head(alembic_cfg: Config) -> None:
    """``/readyz`` compares the database with ``SCHEMA_REVISION``: bump it with every new migration."""
    assert ScriptDirectory.from_config(alembic_cfg).get_current_head() == SCHEMA_REVISION


# --- T-012: device health snapshot (spec T-012 §3, decision Q2) ----------------------------

T011_HEAD = "793ccf94cc2f"  # pragma: allowlist secret (Alembic revision id)
T012_HEAD = "c1aee2860fb3"  # pragma: allowlist secret (Alembic revision id)
HEALTH_COLUMNS = {"last_policy_version", "agent_version", "last_flags"}


def test_f4_6_device_health_columns_are_nullable(alembic_cfg: Config, engine: Engine) -> None:
    """Devices paired before T-012 have no heartbeat yet: every new column starts empty.

    Checked at the T-012 head: T-094 moved ``last_policy_version`` to ``device_profile``.
    """
    command.upgrade(alembic_cfg, T012_HEAD)
    columns = {c["name"]: c for c in inspect(engine).get_columns("device")}
    assert HEALTH_COLUMNS <= set(columns)
    assert all(columns[name]["nullable"] for name in HEALTH_COLUMNS)


def test_f4_6_device_health_downgrade_restores_the_t011_table(
    alembic_cfg: Config, engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SQLite drops a column by rebuilding the table: the partial unique index must survive it."""
    command.upgrade(alembic_cfg, "head")
    command.downgrade(alembic_cfg, T011_HEAD)
    reference_url = f"sqlite:///{tmp_path / 't011.db'}"
    monkeypatch.setenv("OGK_DATABASE_URL", reference_url)  # env.py reads the target from here
    command.upgrade(alembic_cfg, T011_HEAD)
    reference = create_engine(reference_url)
    try:
        assert _ddl(engine) == _ddl(reference)
    finally:
        reference.dispose()


def test_f4_2_command_migration_backfills_existing_rows(alembic_cfg: Config, engine: Engine) -> None:
    """A command row from before T-044 gets the child of its device and ``created_at + 5 min``."""
    command.upgrade(alembic_cfg, BEFORE_T044)
    ids = {name: str(uuid.uuid4()).replace("-", "") for name in ("parent", "child", "device", "cmd")}
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO parent (id, email_enc, email_hash, account_name_enc, pw_hash)"
                " VALUES (:parent, 'e', :h, 'n', 'p')"
            ),
            {**ids, "h": "a" * 64},
        )
        conn.execute(
            text(
                "INSERT INTO child (id, parent_id, display_name_enc, birth_year_enc) VALUES (:child, :parent, 'c', 'y')"
            ),
            ids,
        )
        conn.execute(
            text(
                "INSERT INTO device (id, child_id, fingerprint_hash, agent_pubkey)"
                " VALUES (:device, :child, :h, zeroblob(32))"
            ),
            {**ids, "h": "b" * 64},
        )
        conn.execute(
            text(
                "INSERT INTO command (id, device_id, kind, args, created_at, status)"
                " VALUES (:cmd, :device, 'lock', '{}', '2026-12-01 10:00:00', 'pending')"
            ),
            ids,
        )
    command.upgrade(alembic_cfg, "head")
    with engine.connect() as conn:
        row = conn.execute(text("SELECT child_id, not_after, result, code FROM command")).one()
    assert row[0].replace("-", "") == ids["child"]
    assert str(row[1]).startswith("2026-12-01 10:05:00")
    assert (row[2], row[3]) == (None, None)
    command.downgrade(alembic_cfg, BEFORE_T044)
    assert "child_id" not in {c["name"] for c in inspect(engine).get_columns("command")}


# --- T-051: the clear-text rows are encrypted (spec T-051 §2.6) ------------------------------

TOTP = "JBSWY3DPEHPK3PXP"  # pragma: allowlist secret (well-known RFC example, test only)
_PARENT = table(
    "parent",
    column("id", Uuid),
    column("email_enc", String),
    column("email_hash", String),
    column("account_name_enc", String),
    column("pw_hash", String),
    column("totp_secret_enc", String),
)
_CHILD = table(
    "child",
    column("id", Uuid),
    column("parent_id", Uuid),
    column("display_name_enc", String),
    column("birth_year", Integer),
)
_DEVICE = table(
    "device",
    column("id", Uuid),
    column("child_id", Uuid),
    column("fingerprint_hash", String),
    column("agent_pubkey", LargeBinary),
    column("hostname_enc", String),
)
PID, PID2, CID, CID2, DID = (uuid.uuid4() for _ in range(5))


def _parent(pid: uuid.UUID, email: str, name: str, totp: str | None) -> dict[str, object]:
    return {
        "id": pid,
        "email_enc": email,
        "email_hash": pid.hex * 2,
        "account_name_enc": name,
        "pw_hash": "x",
        "totp_secret_enc": totp,
    }


def _clear_rows(engine: Engine) -> None:
    """Two families as T-050 wrote them: clear text, one TOTP secret and one hostname, the rest NULL."""
    with engine.begin() as conn:
        conn.execute(
            _PARENT.insert(),
            [_parent(PID, "lan@example.test", "Mẹ Lan", TOTP), _parent(PID2, "hai@example.test", "Bố Hải", None)],
        )
        conn.execute(
            _CHILD.insert(),
            [
                {"id": CID, "parent_id": PID, "display_name_enc": "Bình", "birth_year": 2017},
                {"id": CID2, "parent_id": PID2, "display_name_enc": "An", "birth_year": 2016},
            ],
        )
        device = {"id": DID, "child_id": CID, "fingerprint_hash": "f" * 64, "agent_pubkey": b"k" * 32}
        conn.execute(_DEVICE.insert(), {**device, "hostname_enc": "AN-PC"})


def _all(engine: Engine, sql: str) -> list[tuple[object, ...]]:
    with engine.connect() as conn:
        return [tuple(row) for row in conn.execute(text(sql))]


def _by_id(engine: Engine, sql: str) -> dict[uuid.UUID, tuple[object, ...]]:
    """Rows keyed by id; SQLite keeps a UUID as 32 hex characters."""
    return {uuid.UUID(str(row[0])): row[1:] for row in _all(engine, sql)}


def test_f5_migration_encrypts_existing_rows(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, T012_HEAD)
    _clear_rows(engine)
    command.upgrade(alembic_cfg, "head")
    cipher = AesGcmFieldCipher(DATA_KEY)
    parents = _by_id(engine, "SELECT id, email_enc, account_name_enc, totp_secret_enc FROM parent")
    email, name, totp = (str(value) for value in parents[PID])
    assert "lan@" not in email and "Mẹ" not in name and TOTP not in totp
    assert cipher.decrypt(EncryptedColumn.PARENT_EMAIL, PID, email) == "lan@example.test"
    assert cipher.decrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, PID, name) == "Mẹ Lan"
    assert cipher.decrypt(EncryptedColumn.PARENT_TOTP, PID, totp) == TOTP
    assert cipher.decrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, PID2, str(parents[PID2][1])) == "Bố Hải"
    assert parents[PID2][2] is None  # NULL stays NULL
    children = _by_id(engine, "SELECT id, display_name_enc, birth_year_enc FROM child")
    assert cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, CID, str(children[CID][0])) == "Bình"
    assert cipher.decrypt(EncryptedColumn.CHILD_BIRTH_YEAR, CID, str(children[CID][1])) == "2017"
    assert cipher.decrypt(EncryptedColumn.CHILD_BIRTH_YEAR, CID2, str(children[CID2][1])) == "2016"
    assert "birth_year" not in {c["name"] for c in inspect(engine).get_columns("child")}
    ((hostname,),) = _all(engine, "SELECT hostname_enc FROM device")
    assert cipher.decrypt(EncryptedColumn.DEVICE_HOSTNAME, DID, str(hostname)) == "AN-PC"
    with pytest.raises(FieldDecryptError):  # bound to its own row: the other child's year does not open here
        cipher.decrypt(EncryptedColumn.CHILD_BIRTH_YEAR, CID, str(children[CID2][1]))


def test_f5_migration_downgrade_restores_clear_text(
    alembic_cfg: Config, engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command.upgrade(alembic_cfg, T012_HEAD)
    _clear_rows(engine)
    command.upgrade(alembic_cfg, "head")
    command.downgrade(alembic_cfg, T012_HEAD)
    parents = _by_id(engine, "SELECT id, email_enc, account_name_enc, totp_secret_enc FROM parent")
    assert parents == {PID: ("lan@example.test", "Mẹ Lan", TOTP), PID2: ("hai@example.test", "Bố Hải", None)}
    assert _by_id(engine, "SELECT id, display_name_enc, birth_year FROM child") == {
        CID: ("Bình", 2017),
        CID2: ("An", 2016),
    }
    assert _all(engine, "SELECT hostname_enc FROM device") == [("AN-PC",)]
    reference_url = f"sqlite:///{tmp_path / 't012.db'}"
    monkeypatch.setenv("OGK_DATABASE_URL", reference_url)
    command.upgrade(alembic_cfg, T012_HEAD)
    reference = create_engine(reference_url)
    try:
        assert _ddl(engine) == _ddl(reference)  # the integer column and its CHECK are back
    finally:
        reference.dispose()


def _state(engine: Engine) -> tuple[object, ...]:
    return (
        _ddl(engine),
        _all(engine, "SELECT * FROM parent"),
        _all(engine, "SELECT * FROM child"),
        _all(engine, "SELECT version_num FROM alembic_version"),
    )


@pytest.mark.parametrize("problem", ["unset", "missing", "short", "unsafe"])
def test_f5_migration_needs_key_before_writing(
    alembic_cfg: Config, engine: Engine, monkeypatch: pytest.MonkeyPatch, problem: str
) -> None:
    command.upgrade(alembic_cfg, T012_HEAD)
    _clear_rows(engine)
    before = _state(engine)
    key = Path(os.environ["OGK_DATA_KEY_FILE"])
    if problem == "unset":
        monkeypatch.delenv("OGK_DATA_KEY_FILE")
    elif problem == "missing":
        key.unlink()
    elif problem == "short":
        key.write_bytes(b"k" * 16)
    elif os.name == "posix":
        key.chmod(0o644)
    else:
        pytest.skip("POSIX modes only")
    with pytest.raises(RuntimeError, match="OGK_DATA_KEY_FILE"):
        command.upgrade(alembic_cfg, "head")
    assert _state(engine) == before
    assert before[-1] == [(T012_HEAD,)]


def test_f5_migration_refuses_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OGK_DATABASE_URL", "postgresql://ogk@localhost/ogk")
    cfg = Config(str(SERVER_DIR / "alembic.ini"), output_buffer=io.StringIO())
    cfg.attributes["configure_logger"] = False
    with pytest.raises(RuntimeError, match="live database"):
        command.upgrade(cfg, f"{T012_HEAD}:head", sql=True)


def test_f5_migration_refuses_the_lookup_key(
    alembic_cfg: Config, engine: Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sealing every row with the lookup key would leave a database the server refuses to open."""
    command.upgrade(alembic_cfg, T012_HEAD)
    _clear_rows(engine)
    before = _state(engine)
    monkeypatch.setenv("OGK_LOOKUP_KEY_FILE", os.environ["OGK_DATA_KEY_FILE"])
    with pytest.raises(RuntimeError, match="lookup key"):
        command.upgrade(alembic_cfg, "head")
    assert _state(engine) == before


def test_f5_downgrade_with_a_bad_value_leaves_the_database_untouched(alembic_cfg: Config, engine: Engine) -> None:
    """Every value is decrypted before the first change: one bad row stops the downgrade cleanly."""
    command.upgrade(alembic_cfg, T012_HEAD)
    _clear_rows(engine)
    command.upgrade(alembic_cfg, BEFORE_T044)  # the T-051 revision alone: later revisions downgrade first
    with engine.begin() as conn:  # a year moved from the other child: does not decrypt for this row
        other = conn.execute(text("SELECT birth_year_enc FROM child WHERE id = :i"), {"i": CID2.hex}).scalar_one()
        conn.execute(text("UPDATE child SET birth_year_enc = :v WHERE id = :i"), {"v": other, "i": CID.hex})
    before = _state(engine)
    with pytest.raises(RuntimeError, match=r"child\.birth_year_enc does not decrypt"):
        command.downgrade(alembic_cfg, T012_HEAD)
    assert _state(engine) == before


def test_f5_upgrade_refuses_a_row_it_cannot_update(alembic_cfg: Config, engine: Engine) -> None:
    """An id written outside the ORM (hyphenated text) would be skipped and stay clear text: refuse."""
    command.upgrade(alembic_cfg, T012_HEAD)
    _clear_rows(engine)
    with engine.begin() as conn:
        conn.execute(text("UPDATE device SET id = :h WHERE id = :i"), {"h": str(DID), "i": DID.hex})
    with pytest.raises(RuntimeError, match=r"device\.hostname_enc: a row was not updated"):
        command.upgrade(alembic_cfg, "head")


def test_f5_migrated_database_file_has_no_clear_text(alembic_cfg: Config, engine: Engine, db_url: str) -> None:
    """S11 on an upgraded database: the clear values do not survive in the file or its WAL."""
    command.upgrade(alembic_cfg, T012_HEAD)
    _clear_rows(engine)
    command.upgrade(alembic_cfg, "head")
    engine.dispose()
    path = Path(db_url.removeprefix("sqlite:///"))
    raw = b"".join(p.read_bytes() for p in (path, path.with_name(path.name + "-wal")) if p.exists())
    for clear in ("lan@example.test", "Mẹ Lan", "Bố Hải", "Bình", "AN-PC", TOTP):
        assert clear.encode("utf-8") not in raw, clear


# --- T-094: device profiles (spec T-094 §2 "Migration", T-084 §3.1) ---------------------------

BEFORE_T094 = "4a1c0d9e7b52"  # pragma: allowlist secret (Alembic revision id: T-044, the one before T-094)
P_AN, P_MINH, C_AN, C_MINH, D_AN, D_AN_OLD, D_MINH = (uuid.uuid4().hex for _ in range(7))


def _seed_before_t094(engine: Engine) -> None:
    """Two families: An has an active and a revoked PC, Minh (another parent) one active PC."""
    with engine.begin() as conn:
        for pid in (P_AN, P_MINH):
            conn.execute(
                text(
                    "INSERT INTO parent (id, email_enc, email_hash, account_name_enc, pw_hash)"
                    " VALUES (:p, 'e', :h, 'n', 'x')"
                ),
                {"p": pid, "h": pid * 2},
            )
        for cid, pid in ((C_AN, P_AN), (C_MINH, P_MINH)):
            conn.execute(
                text("INSERT INTO child (id, parent_id, display_name_enc, birth_year_enc) VALUES (:c, :p, 'c', 'y')"),
                {"c": cid, "p": pid},
            )
        for did, cid, status, version in (
            (D_AN, C_AN, "active", 7),
            (D_AN_OLD, C_AN, "revoked", 3),
            (D_MINH, C_MINH, "active", None),
        ):
            conn.execute(
                text(
                    "INSERT INTO device (id, child_id, fingerprint_hash, agent_pubkey, status, last_policy_version)"
                    " VALUES (:d, :c, :h, zeroblob(32), :s, :v)"
                ),
                {"d": did, "c": cid, "h": did * 2, "s": status, "v": version},
            )
        conn.execute(
            text(
                "INSERT INTO refresh_token (token_hash, device_id, family_id, expires_at)"
                " VALUES (:h, :d, :f, '2027-01-01 00:00:00')"
            ),
            {"h": "c" * 64, "d": D_AN, "f": uuid.uuid4().hex},
        )


def _hex(value: object) -> str:
    return str(value).replace("-", "")


def test_f4_1_migration_backfills_profiles(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, BEFORE_T094)
    _seed_before_t094(engine)
    command.upgrade(alembic_cfg, "head")
    owners = {_hex(d): _hex(p) for d, p in _all(engine, "SELECT id, parent_id FROM device")}
    assert owners == {D_AN: P_AN, D_AN_OLD: P_AN, D_MINH: P_MINH}
    profiles = {
        (_hex(d), _hex(c)): v
        for d, c, v in _all(engine, "SELECT device_id, child_id, last_policy_version FROM device_profile")
    }
    assert profiles == {(D_AN, C_AN): 7, (D_MINH, C_MINH): None}  # none for the revoked PC
    device_columns = {c["name"] for c in inspect(engine).get_columns("device")}
    assert not device_columns & {"child_id", "last_policy_version"}
    assert _all(engine, "SELECT count(*) FROM device_removal") == [(0,)]
    assert _all(engine, "SELECT count(*) FROM refresh_token") == [(1,)]  # the table rebuild cascaded nothing


def test_f4_1_profile_constraints(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, "head")
    insp = inspect(engine)
    parent_fk = {(fk["referred_table"], fk["options"].get("ondelete")) for fk in insp.get_foreign_keys("device")}
    assert parent_fk == {("parent", "CASCADE")}
    assert not {c["name"]: c for c in insp.get_columns("device")}["parent_id"]["nullable"]
    assert insp.get_pk_constraint("device_profile")["constrained_columns"] == ["device_id", "child_id"]
    profile_fks = {
        (fk["referred_table"], fk["options"].get("ondelete")) for fk in insp.get_foreign_keys("device_profile")
    }
    assert profile_fks == {("device", "CASCADE"), ("child", "CASCADE")}
    assert insp.get_pk_constraint("device_removal")["constrained_columns"] == ["device_id", "child_id"]
    removal_fks = [fk["referred_table"] for fk in insp.get_foreign_keys("device_removal")]
    assert removal_fks == ["device"]  # no FK on child_id: the row outlives the child


def test_f4_1_migration_downgrade_restores_the_single_child(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, BEFORE_T094)
    _seed_before_t094(engine)
    command.upgrade(alembic_cfg, "head")
    with engine.begin() as conn:  # the revoked PC has no binding: give it one so the downgrade may run
        conn.execute(
            text(
                "INSERT INTO device_profile (device_id, child_id, created_at, pc_number)"
                " VALUES (:d, :c, CURRENT_TIMESTAMP, 2)"
            ),
            {"d": D_AN_OLD, "c": C_AN},
        )
    command.downgrade(alembic_cfg, BEFORE_T094)
    rows = {_hex(d): (_hex(c), v) for d, c, v in _all(engine, "SELECT id, child_id, last_policy_version FROM device")}
    assert rows == {D_AN: (C_AN, 7), D_AN_OLD: (C_AN, None), D_MINH: (C_MINH, None)}
    assert {"device_profile", "device_removal"}.isdisjoint(_tables(engine))


def test_f4_1_migration_downgrade_refuses_multi_binding(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, BEFORE_T094)
    _seed_before_t094(engine)
    command.upgrade(alembic_cfg, "head")  # the revoked PC has no binding
    with pytest.raises(RuntimeError, match="exactly one bound child"):
        command.downgrade(alembic_cfg, BEFORE_T094)
    with engine.begin() as conn:  # and a shared PC: two bindings (T-095 is already undone)
        conn.execute(text("UPDATE child SET parent_id = :p WHERE id = :c"), {"p": P_AN, "c": C_MINH})
        conn.execute(
            text("INSERT INTO device_profile (device_id, child_id, created_at) VALUES (:d, :c, CURRENT_TIMESTAMP)"),
            {"d": D_AN, "c": C_MINH},
        )
        conn.execute(text("DELETE FROM device WHERE id = :d"), {"d": D_AN_OLD})
    with pytest.raises(RuntimeError, match="exactly one bound child"):
        command.downgrade(alembic_cfg, BEFORE_T094)
    assert "device_profile" in _tables(engine)


def test_f4_1_migration_downgrade_refuses_open_removals(alembic_cfg: Config, engine: Engine) -> None:
    """Review #140: an open ``device_removal`` (a PC that must still erase a child) is never dropped silently."""
    command.upgrade(alembic_cfg, BEFORE_T094)
    _seed_before_t094(engine)
    command.upgrade(alembic_cfg, "head")
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM device WHERE id = :d"), {"d": D_AN_OLD})  # every PC has one binding
        conn.execute(
            text("INSERT INTO device_removal (device_id, child_id, created_at) VALUES (:d, :c, CURRENT_TIMESTAMP)"),
            {"d": D_AN, "c": uuid.uuid4().hex},
        )
    with pytest.raises(RuntimeError, match="open device removals"):
        command.downgrade(alembic_cfg, BEFORE_T094)
    assert "device_removal" in _tables(engine)
    with engine.begin() as conn:  # a finished removal may go
        conn.execute(text("UPDATE device_removal SET done_at = CURRENT_TIMESTAMP"))
    command.downgrade(alembic_cfg, BEFORE_T094)
    assert "device_removal" not in _tables(engine)


# --- T-047: audit_log is append-only ------------------------------------------------------------

T094_HEAD = "f002f7072264"  # pragma: allowlist secret (Alembic revision id)


def _triggers(engine: Engine) -> set[str]:
    return {
        name
        for (name,) in _all(engine, "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_log'")
    }


def test_f4_4_triggers_match_migration(alembic_cfg: Config, engine: Engine, tmp_path: Path) -> None:
    """Upgrade creates both triggers, identical to ``create_all`` (``test_migration_ddl_equals_models_ddl``)."""
    command.upgrade(alembic_cfg, "head")
    assert _triggers(engine) == {"audit_log_no_update", "audit_log_no_delete"}
    models_engine = create_engine(f"sqlite:///{tmp_path / 'models.db'}")
    Base.metadata.create_all(models_engine)
    try:
        assert _triggers(models_engine) == _triggers(engine)
        assert _ddl(models_engine) == _ddl(engine)
    finally:
        models_engine.dispose()


def test_f4_4_audit_triggers_downgrade_removes_them(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, "head")
    command.downgrade(alembic_cfg, T094_HEAD)
    assert _triggers(engine) == set()
    command.upgrade(alembic_cfg, "head")
    assert len(_triggers(engine)) == 2


def test_f4_4_audit_triggers_render_valid_postgresql(monkeypatch: pytest.MonkeyPatch) -> None:
    """Offline SQL of the T-047 revision alone (the earlier T-051 one refuses offline mode)."""
    monkeypatch.setenv("OGK_DATABASE_URL", "postgresql://ogk@localhost/ogk")
    out = io.StringIO()
    cfg = Config(str(SERVER_DIR / "alembic.ini"), output_buffer=out)
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, f"{T094_HEAD}:head", sql=True)
    sql = out.getvalue()
    assert "LANGUAGE plpgsql" in sql
    assert "RAISE EXCEPTION 'audit_log is append-only'" in sql
    assert sql.count("FOR EACH ROW EXECUTE FUNCTION audit_log_refuse_change()") == 2
    # row triggers do not fire on TRUNCATE: a statement trigger refuses it (security review of T-047)
    assert "BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT" in sql
    for statement in AUDIT_TRIGGERS_POSTGRESQL:  # the migration carries the same text as models.py
        assert statement in sql
    assert "CREATE INDEX ix_audit_log_target_seq ON audit_log (target, seq)" in sql


# --- T-048: child request decisions (spec T-048 §3.1) ----------------------------------------
BEFORE_T048 = "7e3a91c4d5b2"  # pragma: allowlist secret (Alembic revision id: T-047, the one before T-048)


def _family(conn: Connection) -> dict[str, str]:
    """One parent, one child, one device, as hex ids (how SQLAlchemy stores ``Uuid`` on SQLite)."""
    ids = {name: uuid.uuid4().hex for name in ("parent", "child", "device")}
    conn.execute(
        text(
            "INSERT INTO parent (id, email_enc, email_hash, account_name_enc, pw_hash)"
            " VALUES (:parent, 'e', :h, 'n', 'p')"
        ),
        {**ids, "h": uuid.uuid4().hex * 2},
    )
    conn.execute(
        text("INSERT INTO child (id, parent_id, display_name_enc, birth_year_enc) VALUES (:child, :parent, 'c', 'y')"),
        ids,
    )
    conn.execute(
        text(
            "INSERT INTO device (id, parent_id, fingerprint_hash, agent_pubkey)"
            " VALUES (:device, :parent, :h, zeroblob(32))"
        ),
        {**ids, "h": uuid.uuid4().hex * 2},
    )
    conn.execute(  # T-094: the PC serves the child through a binding, not a ``device.child_id``
        text(
            "INSERT INTO device_profile (device_id, child_id, created_at, pc_number)"
            " VALUES (:device, :child, CURRENT_TIMESTAMP, 1)"
        ),
        ids,
    )
    return ids


def _request(conn: Connection, ids: dict[str, str], status: str = "pending", code: str | None = None) -> str:
    eid = uuid.uuid4().hex
    decided = None if status == "pending" else "2026-12-22 10:05:00"
    conn.execute(
        text(
            "INSERT INTO child_request (eid, child_id, device_id, kind, minutes, reason, status, created_at,"
            " decided_at, decision_code) VALUES (:eid, :child, :device, 'more_time', 15, 'homework', :status,"
            " '2026-12-22 10:00:00', :decided, :code)"
        ),
        {**ids, "eid": eid, "status": status, "decided": decided, "code": code},
    )
    return eid


def _command(conn: Connection, ids: dict[str, str], kind: str) -> None:
    conn.execute(
        text(
            "INSERT INTO command (id, device_id, child_id, kind, args, created_at, not_after, status)"
            " VALUES (:cmd, :device, :child, :kind, '{}', '2026-12-22 10:00:00', '2026-12-22 10:05:00', 'pending')"
        ),
        {**ids, "cmd": uuid.uuid4().hex, "kind": kind},
    )


def test_nt3_child_request_decision_columns(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, "head")
    columns = {c["name"]: c["nullable"] for c in inspect(engine).get_columns("child_request")}
    assert {k: columns[k] for k in ("decision_code", "cmd_id", "notice_cmd_id")} == dict.fromkeys(
        ("decision_code", "cmd_id", "notice_cmd_id"), True
    )
    with engine.begin() as conn:
        ids = _family(conn)
        _request(conn, ids, "approved", "by_parent")
        _request(conn, ids, "rejected", "expired")
    for status, code in (("pending", "by_parent"), ("approved", None), ("rejected", "bored")):
        with pytest.raises(IntegrityError), engine.begin() as conn:
            _request(conn, ids, status, code)


def test_nt3_one_pending_more_time_per_child_index(alembic_cfg: Config, engine: Engine) -> None:
    """The partial unique index lets a child have one pending `more_time`, and any number of decided ones."""
    command.upgrade(alembic_cfg, "head")
    with engine.begin() as conn:
        ids = _family(conn)
        _request(conn, ids)
        _request(conn, ids, "rejected", "expired")
    with pytest.raises(IntegrityError), engine.begin() as conn:
        _request(conn, ids)
    with engine.begin() as conn:  # another child of the same family is not affected
        other = _family(conn)
        _request(conn, other)


def test_nt3_command_kind_check_allows_request_decided(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, "head")
    with engine.begin() as conn:
        ids = _family(conn)
        _command(conn, ids, "request_decided")
    with pytest.raises(IntegrityError), engine.begin() as conn:
        _command(conn, ids, "reboot_now")


def test_nt3_downgrade_refuses_request_decided_rows(alembic_cfg: Config, engine: Engine) -> None:
    """The old CHECK would reject the row: refuse instead of losing a pending decision."""
    command.upgrade(alembic_cfg, "head")
    with engine.begin() as conn:
        _command(conn, _family(conn), "request_decided")
    with pytest.raises(RuntimeError, match="request_decided"):
        command.downgrade(alembic_cfg, BEFORE_T048)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM command"))
    command.downgrade(alembic_cfg, BEFORE_T048)
    assert "decision_code" not in {c["name"] for c in inspect(engine).get_columns("child_request")}


# --- T-046: history_purge, parent.deletion_requested_at, relaxed audit DELETE trigger ------------

BEFORE_T046 = "7d3e5b19c0a4"  # pragma: allowlist secret (Alembic revision id: T-048, the one before T-046)


def _audit_row(engine: Engine, age: str) -> None:
    """One audit row written ``age`` ago by the database clock (``'-400 days'``)."""
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO audit_log (ts, actor_role, action, target, prev_hash, hash)"
                " VALUES (datetime('now', :age), 'system', 'test', 'system:test', randomblob(32), randomblob(32))"
            ),
            {"age": age},
        )


def _delete_audit(engine: Engine, age: str) -> None:
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_log WHERE ts < datetime('now', :age)"), {"age": age})


def test_f3_4_migration_adds_purge_table_and_deletion_column(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, BEFORE_T094)
    _seed_before_t094(engine)
    command.upgrade(alembic_cfg, "head")
    assert "history_purge" in _tables(engine)
    assert _all(engine, "SELECT deletion_requested_at FROM parent") == [(None,), (None,)]
    assert _all(engine, "SELECT count(*) FROM refresh_token") == [(1,)]  # the parent rebuild cascaded nothing
    indexes = {i["name"] for i in inspect(engine).get_indexes("parent")}
    assert "ix_parent_deletion_requested_at" in indexes
    assert _all(engine, "SELECT history_clearing_since FROM child") == [(None,)] * len(
        _all(engine, "SELECT id FROM child")
    )


def test_f4_4_migration_trigger_lets_only_old_rows_go(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, "head")
    _audit_row(engine, "-400 days")
    _audit_row(engine, "-363 days")
    _delete_audit(engine, "-365 days")  # the old row goes
    assert _all(engine, "SELECT count(*) FROM audit_log") == [(1,)]
    with pytest.raises(Exception, match="append-only"):
        _delete_audit(engine, "+1 day")  # a row younger than 364 days never goes
    with pytest.raises(Exception, match="append-only"), engine.begin() as conn:
        conn.execute(text("UPDATE audit_log SET action = 'x'"))  # no row is ever updated


def test_f4_4_migration_downgrade_restores_the_strict_trigger(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, "head")
    command.downgrade(alembic_cfg, BEFORE_T046)
    assert "history_purge" not in _tables(engine)
    assert "deletion_requested_at" not in {c["name"] for c in inspect(engine).get_columns("parent")}
    assert "history_clearing_since" not in {c["name"] for c in inspect(engine).get_columns("child")}
    _audit_row(engine, "-400 days")
    with pytest.raises(Exception, match="append-only"):
        _delete_audit(engine, "-365 days")
    assert _triggers(engine) == {"audit_log_no_update", "audit_log_no_delete"}


def test_f4_4_relaxed_trigger_renders_valid_postgresql(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OGK_DATABASE_URL", "postgresql://ogk@localhost/ogk")
    out = io.StringIO()
    cfg = Config(str(SERVER_DIR / "alembic.ini"), output_buffer=out)
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, f"{BEFORE_T046}:head", sql=True)
    sql = out.getvalue()
    assert "DROP TRIGGER audit_log_no_delete ON audit_log" in sql
    assert "FOR EACH ROW WHEN (OLD.ts >= now() - interval '364 days') EXECUTE FUNCTION" in sql
    assert "WHERE deletion_requested_at IS NOT NULL" in sql
    assert "CREATE TABLE history_purge" in sql


# --- T-099: two-step verification ---------------------------------------------------------------

BEFORE_T099 = "5a40c2f49feb"  # pragma: allowlist secret (Alembic revision id)


def test_f5_totp_migration_keeps_rows_and_downgrade_drops_pending_steps(alembic_cfg: Config, engine: Engine) -> None:
    command.upgrade(alembic_cfg, BEFORE_T099)
    pid, cid = uuid.uuid4().hex, uuid.uuid4().hex
    session_row = "INSERT INTO session (id_hash, parent_id, expires_at, csrf_secret{0}) VALUES (:h, :p, :e, 'c'{1})"
    expires = "2026-12-27 10:00:00.000000"
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO parent (id, email_enc, email_hash, account_name_enc, pw_hash)"
                " VALUES (:p, 'e', :h, 'n', 'x')"
            ),
            {"p": pid, "h": "a" * 64},
        )
        conn.execute(
            text("INSERT INTO child (id, parent_id, display_name_enc, birth_year_enc) VALUES (:c, :p, 'n', 'y')"),
            {"c": cid, "p": pid},
        )
        conn.execute(text(session_row.format("", "")), {"h": "1" * 64, "p": pid, "e": expires})
    command.upgrade(alembic_cfg, "head")
    assert _all(engine, "SELECT totp_enabled_at, totp_last_step, totp_failures, totp_locked_until FROM parent") == [
        (None, None, 0, None)
    ]
    assert _all(engine, "SELECT mfa_pending FROM session") == [(0,)]
    with engine.begin() as conn:
        conn.execute(text(session_row.format(", mfa_pending", ", 1")), {"h": "2" * 64, "p": pid, "e": expires})
    command.downgrade(alembic_cfg, BEFORE_T099)
    assert _all(engine, "SELECT id_hash FROM session") == [("1" * 64,)]  # never a session without the code
    assert _all(engine, "SELECT id FROM child") == [(cid,)]
    assert "recovery_code" not in _tables(engine)


# --- T-095: the number of a child's PC ------------------------------------------------------------

BEFORE_T095 = "c93e5d71a8b4"  # pragma: allowlist secret (Alembic revision id: T-099)


def test_f4_1_migration_numbers_existing_bindings(alembic_cfg: Config, engine: Engine) -> None:
    """1, 2, 3 per child in pairing order; two PCs paired in the same second get different numbers."""
    command.upgrade(alembic_cfg, BEFORE_T095)
    first, same_a, same_b = "f" * 32, "a" * 32, "b" * 32
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO parent (id, email_enc, email_hash, account_name_enc, pw_hash)"
                " VALUES (:p, 'e', :h, 'n', 'x')"
            ),
            {"p": P_AN, "h": P_AN * 2},
        )
        for cid in (C_AN, C_MINH):
            conn.execute(
                text("INSERT INTO child (id, parent_id, display_name_enc, birth_year_enc) VALUES (:c, :p, 'c', 'y')"),
                {"c": cid, "p": P_AN},
            )
        for did in (first, same_a, same_b):
            conn.execute(
                text(
                    "INSERT INTO device (id, parent_id, fingerprint_hash, agent_pubkey)"
                    " VALUES (:d, :p, :h, zeroblob(32))"
                ),
                {"d": did, "p": P_AN, "h": did * 2},
            )
        for did, cid, day in ((same_b, C_AN, 2), (same_a, C_AN, 2), (first, C_AN, 1), (same_b, C_MINH, 3)):
            conn.execute(
                text("INSERT INTO device_profile (device_id, child_id, created_at) VALUES (:d, :c, :at)"),
                {"d": did, "c": cid, "at": f"2026-12-0{day} 08:00:00.000000"},
            )
    command.upgrade(alembic_cfg, "head")
    rows = _all(engine, "SELECT device_id, child_id, pc_number FROM device_profile")
    assert {(_hex(d), _hex(c)): n for d, c, n in rows} == {
        (first, C_AN): 1, (same_a, C_AN): 2, (same_b, C_AN): 3, (same_b, C_MINH): 1,
    }  # fmt: skip
    command.downgrade(alembic_cfg, BEFORE_T095)
    assert "pc_number" not in {c["name"] for c in inspect(engine).get_columns("device_profile")}
    assert _all(engine, "SELECT count(*) FROM device_profile") == [(4,)]
