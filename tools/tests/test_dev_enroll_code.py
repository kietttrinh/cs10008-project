"""Tests for tools/dev_enroll_code.py (dev-only pairing code, demo policy, publish). Owner: SV-Server · Task: T-011, T-012, T-020, T-050."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import os
import pathlib
import re
import sys
import uuid
from datetime import UTC, timedelta

import pytest
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ogk_core.crypto.signing import verify
from ogk_core.domain.policy_parser import parse_policy_body
from ogk_core.domain.schedule import Schedule
from ogk_core.protocol.messages import SignedEnvelope, normalize_enroll_code
from ogk_server.application.ports import EncryptedColumn
from ogk_server.auth.email_lookup import EmailHasher
from ogk_server.auth.passwords import PasswordService
from ogk_server.infra.field_cipher import AesGcmFieldCipher
from ogk_server.infra.models import AuditLog, Base, Child, EnrollCode, Parent, Policy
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


LOOKUP_KEY = os.urandom(32)
DATA_KEY = os.urandom(32)
DEMO_PW = "demo password 2026"  # test-only


@pytest.fixture(autouse=True)
def dev_environment(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """What a developer sets: OGK_ENV=dev, the server's lookup and data keys, a demo password."""
    for name, raw in (("OGK_LOOKUP_KEY_FILE", LOOKUP_KEY), ("OGK_DATA_KEY_FILE", DATA_KEY)):
        key = tmp_path / f"{name.lower()}.key"
        key.write_bytes(raw)
        key.chmod(0o600)
        monkeypatch.setenv(name, str(key))
    monkeypatch.setenv("OGK_ENV", "dev")
    monkeypatch.setenv("OGK_DEMO_PASSWORD", DEMO_PW)
    cheap = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)  # the real parameters are slow
    monkeypatch.setattr(tool, "PasswordService", lambda: PasswordService(cheap))


@pytest.fixture
def database(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> pathlib.Path:
    """A migrated-schema SQLite file that the tool finds through OGK_DATABASE_URL."""
    path = tmp_path / "ogk.db"
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    engine.dispose()
    monkeypatch.setenv("OGK_DATABASE_URL", f"sqlite+aiosqlite:///{path}")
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
    assert (
        AesGcmFieldCipher(DATA_KEY).decrypt(EncryptedColumn.PARENT_EMAIL, parent.id, parent.email_enc)
        == tool.DEMO_EMAIL
    )


def test_f5_dev_tool_encrypts(database: pathlib.Path) -> None:
    """T-051: the demo family is encrypted with the server's data key, so the server can read it."""
    tool.main(["--demo"])
    (parent,), (child,) = _rows(database, Parent), _rows(database, Child)
    cipher = AesGcmFieldCipher(DATA_KEY)
    assert tool.DEMO_EMAIL not in parent.email_enc and "Mẹ" not in parent.account_name_enc
    assert cipher.decrypt(EncryptedColumn.PARENT_ACCOUNT_NAME, parent.id, parent.account_name_enc) == "Mẹ"
    assert cipher.decrypt(EncryptedColumn.CHILD_DISPLAY_NAME, child.id, child.display_name_enc) == "An"


def test_f5_dev_tool_refuses_the_lookup_key_as_data_key(
    database: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("OGK_DATA_KEY_FILE", os.environ["OGK_LOOKUP_KEY_FILE"])
    assert tool.main(["--demo"]) == 2
    assert "lookup key" in capsys.readouterr().err
    assert _rows(database, Parent) == []


@pytest.mark.parametrize(
    "problem",
    ["missing", pytest.param("unsafe", marks=pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes"))],
)
def test_f5_dev_tool_needs_data_key(
    database: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], problem: str
) -> None:
    if problem == "missing":
        monkeypatch.delenv("OGK_DATA_KEY_FILE")
    else:
        pathlib.Path(os.environ["OGK_DATA_KEY_FILE"]).chmod(0o644)
    assert tool.main(["--demo"]) == 2
    assert "cannot set up the demo parent" in capsys.readouterr().err
    assert _rows(database, Parent) == [] and _rows(database, Child) == []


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


@pytest.mark.parametrize("env", [None, "", "prod", "production", "staging", "DEV", "dev "])
def test_dev_cli_refuses_without_ogk_env_dev(
    database: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], env: str | None
) -> None:
    """Only OGK_ENV=dev exactly: a server host without OGK_ENV is closed (spec T-050 §2)."""
    if env is None:
        monkeypatch.delenv("OGK_ENV")
    else:
        monkeypatch.setenv("OGK_ENV", env)
    assert tool.main(["--demo"]) == 2
    assert "OGK_ENV=dev" in capsys.readouterr().err
    assert _rows(database, Parent) == []


def test_refuses_pairing_codes_for_a_child_too(database: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tool.main(["--demo"])
    (child,) = _rows(database, Child)
    monkeypatch.setenv("OGK_ENV", "prod")
    assert tool.main(["--child", str(child.id)]) == 2
    assert len(_rows(database, EnrollCode)) == 1


def test_demo_parent_can_log_in_with_the_server_lookup_key_and_demo_password(database: pathlib.Path) -> None:
    assert tool.main(["--demo"]) == 0
    (parent,) = _rows(database, Parent)
    assert parent.email_hash == EmailHasher(LOOKUP_KEY).hash(tool.DEMO_EMAIL)
    assert PasswordHasher().verify(parent.pw_hash, DEMO_PW)
    assert DEMO_PW not in parent.pw_hash


def test_demo_password_is_asked_when_not_in_the_environment(
    database: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OGK_DEMO_PASSWORD")
    monkeypatch.setattr(tool.getpass, "getpass", lambda prompt: "typed at the prompt")
    assert tool.main(["--demo"]) == 0
    (parent,) = _rows(database, Parent)
    assert PasswordHasher().verify(parent.pw_hash, "typed at the prompt")


def test_existing_demo_parent_keeps_its_password_without_a_new_one(
    database: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool.main(["--demo"])
    monkeypatch.delenv("OGK_DEMO_PASSWORD")
    monkeypatch.setattr(tool.getpass, "getpass", lambda prompt: pytest.fail("must not prompt"))
    assert tool.main(["--demo"]) == 0
    (parent,) = _rows(database, Parent)
    assert PasswordHasher().verify(parent.pw_hash, DEMO_PW)


def test_demo_password_can_be_replaced(database: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tool.main(["--demo"])
    monkeypatch.setenv("OGK_DEMO_PASSWORD", "another demo password")
    tool.main(["--demo"])
    (parent,) = _rows(database, Parent)
    assert PasswordHasher().verify(parent.pw_hash, "another demo password")


@pytest.mark.parametrize(
    "problem",
    ["missing", pytest.param("unsafe", marks=pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes"))],
)
def test_demo_needs_the_server_lookup_key(
    database: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], problem: str
) -> None:
    if problem == "missing":
        monkeypatch.delenv("OGK_LOOKUP_KEY_FILE")
    else:
        pathlib.Path(os.environ["OGK_LOOKUP_KEY_FILE"]).chmod(0o644)
    assert tool.main(["--demo"]) == 2
    assert "cannot set up the demo parent" in capsys.readouterr().err
    assert _rows(database, Parent) == []


def test_issued_code_is_audited_with_the_current_consent_version(database: pathlib.Path) -> None:
    tool.main(["--demo"])
    (row,) = _rows(database, AuditLog)
    assert row.action == "device.enroll_code_issued"
    assert row.new_value["consent_version"] == tool.CONSENT_VERSION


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
    monkeypatch.setenv("OGK_PUBLIC_ORIGIN", "http://127.0.0.1:8000")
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


# --- --publish (T-020): the parent's edit through the real PublishPolicy, before the dashboard ------


def _latest(database: pathlib.Path) -> Policy:
    return max(_rows(database, Policy), key=lambda row: row.version)


def test_f1_1_publish_quota_edits_on_top_of_the_demo_policy(
    database: pathlib.Path, policy_key: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    """The F1.1 acceptance setting (3-minute quota): v2 = v1 with the quota changed, signed, audited."""
    assert tool.main(["--demo-policy"]) == 0
    capsys.readouterr()
    assert tool.main(["--publish", "--quota", "3", "3"]) == 0
    v1, v2 = sorted(_rows(database, Policy), key=lambda row: row.version)
    assert (v2.version, v2.body["quota_min"]) == (2, {"weekday": 3, "weekend": 3})
    assert v2.body["budgets"] == v1.body["budgets"] and v2.body["domains"] == v1.body["domains"]
    assert v2.body["schedule"] == v1.body["schedule"]  # only what was asked changes
    assert v2.body["set_by"]["display"] == tool.DEMO_PARENT_DISPLAY
    parse_policy_body(verify({POLICY_KID: policy_key.public_key()}, _envelope(v2)))
    (parent,) = _rows(database, Parent)
    (audit,) = _rows(database, AuditLog)  # unlike --demo-policy, a publish is audited (NT5)
    assert (audit.action, audit.actor_id, audit.actor_role) == ("policy.quota_updated", parent.id, "parent")
    assert audit.new_value == {"quota_weekday_min": 3, "quota_weekend_min": 3, "policy_version": 2}
    assert "v2" in capsys.readouterr().out


def test_f1_2_publish_night_lock_and_all_open(database: pathlib.Path, policy_key: Ed25519PrivateKey) -> None:
    assert tool.main(["--publish", "--quota", "60", "60", "--all-open"]) == 0  # no policy yet: v1 from the default
    assert _latest(database).body["schedule"]["weekday"] == Schedule.all_open().to_b64()
    assert tool.main(["--publish", "--night-lock"]) == 0
    body = _latest(database).body
    assert body["schedule"] == {"weekday": Schedule.night_lock().to_b64(), "weekend": Schedule.night_lock().to_b64()}
    assert body["quota_min"] == {"weekday": 60, "weekend": 60}  # the quota stays as it was
    assert [row.action for row in _rows(database, AuditLog)] == [
        "policy.quota_updated",
        "policy.schedule_updated",
        "policy.schedule_updated",
    ]


def test_f1_1_publish_unchanged_settings_writes_nothing(
    database: pathlib.Path, policy_key: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    assert tool.main(["--publish", "--quota", "5", "5"]) == 0
    capsys.readouterr()
    assert tool.main(["--publish", "--quota", "5", "5"]) == 0
    assert len(_rows(database, Policy)) == 1
    assert "unchanged" in capsys.readouterr().out


@pytest.mark.parametrize("env", [None, "", "staging", "prod"], ids=["unset", "empty", "staging", "prod"])
def test_f1_1_publish_refused_without_ogk_env_dev(
    database: pathlib.Path,
    policy_key: Ed25519PrivateKey,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    env: str | None,
) -> None:
    if env is None:
        monkeypatch.delenv("OGK_ENV", raising=False)
    else:
        monkeypatch.setenv("OGK_ENV", env)
    assert tool.main(["--publish", "--quota", "3", "3"]) == 2
    assert _rows(database, Policy) == [] and _rows(database, AuditLog) == []
    assert "refused" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["--publish"],  # nothing to publish
        ["--quota", "3", "3"],  # edit options need --publish
        ["--night-lock"],
        ["--publish", "--night-lock", "--all-open"],
        ["--publish", "--quota", "1441", "3"],
        ["--publish", "--quota", "-1", "3"],
        ["--publish", "--quota", "3"],
        ["--demo", "--publish", "--quota", "3", "3"],
    ],
)
def test_f1_1_publish_arguments_are_checked(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        tool.main(argv)
    assert caught.value.code == 2


# --- --preset, --domain, --app-hash (T-032): the rule use cases, before the dashboard page ----------


def test_f2_4_preset_publishes_the_6_11_preset_with_one_summary_row(
    database: pathlib.Path, policy_key: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    assert tool.main(["--preset", "6-11"]) == 0
    body = _latest(database).body
    assert body["category_verdicts"]["social"] == "block" and body["set_by"]["display"] == tool.DEMO_PARENT_DISPLAY
    assert "olm.vn" in {rule["suffix"] for rule in body["domains"]}  # a row of data/categories.csv
    assert [row.action for row in _rows(database, AuditLog)][-1] == "policy.preset_applied"
    capsys.readouterr()
    assert tool.main(["--preset", "6-11"]) == 0  # again: idempotent
    assert len(_rows(database, Policy)) == 1 and "unchanged" in capsys.readouterr().out


def test_f2_3_domain_publishes_a_rule_and_nt6_is_refused(
    database: pathlib.Path, policy_key: Ed25519PrivateKey, capsys: pytest.CaptureFixture[str]
) -> None:
    assert tool.main(["--domain", "chat.example", "social", "block"]) == 0
    assert _latest(database).body["domains"] == [{"suffix": "chat.example", "category": "social", "verdict": "block"}]
    capsys.readouterr()
    assert tool.main(["--domain", "moet.gov.vn", "education", "block"]) == 1  # NT6: never blocked
    assert "nt6_protected" in capsys.readouterr().err
    assert len(_rows(database, Policy)) == 1


def test_f2_1_app_hash_publishes_a_hash_rule(database: pathlib.Path, policy_key: Ed25519PrivateKey) -> None:
    digest = "cd" * 32
    assert tool.main(["--app-hash", digest, "block"]) == 0
    (rule,) = _latest(database).body["apps"]
    assert (rule["sha256"], rule["verdict"], rule["name"].endswith(".exe")) == (digest, "block", True)


@pytest.mark.parametrize(
    "argv",
    [
        ["--domain", "chat.example", "cooking", "block"],
        ["--domain", "com", "social", "block"],
        ["--app-hash", "xyz", "block"],
        ["--app-hash", "cd" * 32, "maybe"],
        ["--preset", "12-15"],
    ],
)
def test_f2_4_bad_rule_arguments_are_refused_before_anything_runs(
    database: pathlib.Path, policy_key: Ed25519PrivateKey, argv: list[str]
) -> None:
    with pytest.raises(SystemExit):
        tool.main(argv)
    assert _rows(database, Policy) == []


@pytest.mark.parametrize("argv", [["--preset", "6-11"], ["--domain", "chat.example", "social", "block"]])
def test_f2_4_rule_flags_refused_without_ogk_env_dev(
    database: pathlib.Path, policy_key: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    monkeypatch.delenv("OGK_ENV", raising=False)
    assert tool.main(argv) == 2
    assert _rows(database, Policy) == []
