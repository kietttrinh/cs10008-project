"""Every CHECK / UNIQUE / FK of the migrated schema rejects a bad row (PR-36 review, item 3).

Runs against a DB built by ``alembic upgrade head`` — not ``create_all`` — so a constraint that
exists in ``models.py`` but was lost in the migration makes these tests fail. Each case has a
positive control (the valid row is accepted) and asserts the *name* of the violated constraint,
so a row rejected for an unrelated reason does not count.

Owner: SV-Server · Task: T-006
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from ogk_server.infra.models import (
    AuditLog,
    Base,
    Child,
    ChildRequest,
    Command,
    DailyRollup,
    Device,
    EnrollCode,
    Parent,
    ParentSession,
    PasswordReset,
    Policy,
    RefreshToken,
    SignupRequest,
    UsageEvent,
    enable_sqlite_foreign_keys,
)
from sqlalchemy import Engine, create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

SERVER_DIR = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 11, 29, 9, 0, tzinfo=UTC)


@dataclass(frozen=True)
class Ctx:
    """Ids of a committed baseline graph: parent → child → device, plus one policy."""

    parent_id: uuid.UUID
    child_id: uuid.UUID
    device_id: uuid.UUID
    policy_id: uuid.UUID


@pytest.fixture(scope="module")
def migrated_engine(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Engine]:
    url = f"sqlite:///{tmp_path_factory.mktemp('db') / 'constraints.db'}"
    cfg = Config(str(SERVER_DIR / "alembic.ini"))
    cfg.attributes["configure_logger"] = False
    key = tmp_path_factory.mktemp("key") / "data.key"  # the T-051 revision needs the data key
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("OGK_DATABASE_URL", url)
        mp.setenv("OGK_DATA_KEY_FILE", str(key))
        command.upgrade(cfg, "head")
    eng = create_engine(url)
    enable_sqlite_foreign_keys(eng)
    yield eng
    eng.dispose()


@pytest.fixture(scope="module")
def ctx(migrated_engine: Engine) -> Ctx:
    with Session(migrated_engine) as s:
        p = Parent(email_enc="e", email_hash=_h64(), pw_hash="h", account_name_enc="enc")
        s.add(p)
        s.flush()
        c = Child(parent_id=p.id, display_name_enc="e", birth_year_enc="y")
        s.add(c)
        s.flush()
        d = Device(parent_id=p.id, fingerprint_hash=_h64(), agent_pubkey=b"k" * 32)
        pol = _policy(Ctx(p.id, c.id, uuid.uuid4(), uuid.uuid4()), version=1)
        s.add_all([d, pol])
        s.commit()
        return Ctx(p.id, c.id, d.id, pol.id)


def _h64() -> str:
    return uuid.uuid4().hex * 2  # 64 hex characters, unique per call


# --- valid rows (each case below overrides one or two fields) -------------------------------


def _parent(ctx: Ctx, **kw: Any) -> Parent:
    return Parent(**{"email_enc": "e", "email_hash": _h64(), "pw_hash": "h", "account_name_enc": "enc", **kw})


def _child(ctx: Ctx, **kw: Any) -> Child:
    return Child(**{"parent_id": ctx.parent_id, "display_name_enc": "e", "birth_year_enc": "y", **kw})


def _device(ctx: Ctx, **kw: Any) -> Device:
    return Device(**{"parent_id": ctx.parent_id, "fingerprint_hash": _h64(), "agent_pubkey": b"k" * 32, **kw})


def _enroll(ctx: Ctx, **kw: Any) -> EnrollCode:
    base = {"code_hash": _h64(), "child_id": ctx.child_id, "created_at": NOW, "expires_at": NOW + timedelta(minutes=10)}
    return EnrollCode(**{**base, **kw})


def _policy(ctx: Ctx, **kw: Any) -> Policy:
    base = {
        "child_id": ctx.child_id, "version": uuid.uuid4().int % 10**9 + 2, "body": {}, "signature": b"s" * 64,
        "kid": "srv-test", "issued_at": NOW, "expires_at": NOW + timedelta(days=7), "created_by": ctx.parent_id,
    }  # fmt: skip
    return Policy(**{**base, **kw})


def _event(ctx: Ctx, **kw: Any) -> UsageEvent:
    base = {
        "eid": uuid.uuid4(), "ts": NOW, "device_id": ctx.device_id, "child_id": ctx.child_id,
        "type": "app_start", "subject": "notepad.exe", "duration_sec": 60, "policy_id": ctx.policy_id,
    }  # fmt: skip
    return UsageEvent(**{**base, **kw})


def _more_time(ctx: Ctx, **kw: Any) -> ChildRequest:
    base = {"eid": uuid.uuid4(), "child_id": ctx.child_id, "device_id": ctx.device_id, "kind": "more_time",
            "minutes": 15, "reason": "homework", "created_at": NOW}  # fmt: skip
    return ChildRequest(**{**base, **kw})


def _wrong_block(ctx: Ctx, **kw: Any) -> ChildRequest:
    base = {"eid": uuid.uuid4(), "child_id": ctx.child_id, "device_id": ctx.device_id, "kind": "wrong_block",
            "subject": "example-game.test", "created_at": NOW}  # fmt: skip
    return ChildRequest(**{**base, **kw})


def _command(ctx: Ctx, **kw: Any) -> Command:
    base = {"device_id": ctx.device_id, "child_id": ctx.child_id, "kind": "lock", "created_by": ctx.parent_id}
    return Command(**{**base, "not_after": NOW + timedelta(minutes=5), **kw})


def _audit(ctx: Ctx, **kw: Any) -> AuditLog:
    base = {"ts": NOW, "actor_id": ctx.parent_id, "actor_role": "parent", "action": "policy_updated",
            "target": f"child:{ctx.child_id}", "prev_hash": os.urandom(32), "hash": os.urandom(32)}  # fmt: skip
    return AuditLog(**{**base, **kw})


def _session(ctx: Ctx, **kw: Any) -> ParentSession:
    base = {
        "id_hash": _h64(),
        "parent_id": ctx.parent_id,
        "expires_at": NOW + timedelta(hours=12),
        "csrf_secret": "c" * 64,
    }
    return ParentSession(**{**base, **kw})


def _refresh(ctx: Ctx, **kw: Any) -> RefreshToken:
    base = {"token_hash": _h64(), "device_id": ctx.device_id, "family_id": uuid.uuid4(),
            "expires_at": NOW + timedelta(days=30)}  # fmt: skip
    return RefreshToken(**{**base, **kw})


def _rollup(ctx: Ctx, **kw: Any) -> DailyRollup:
    base = {"child_id": ctx.child_id, "day": date(2026, 11, 29), "type": "app_start",
            "subject": f"app{uuid.uuid4().hex[:8]}.exe", "total_sec": 60, "count": 1}  # fmt: skip
    return DailyRollup(**{**base, **kw})


def _signup(ctx: Ctx, **kw: Any) -> SignupRequest:
    base = {"email_hash": _h64(), "email_enc": "enc", "locale": "vi", "token_hash": _h64(), "created_at": NOW,
            "expires_at": NOW + timedelta(minutes=15)}  # fmt: skip
    return SignupRequest(**{**base, **kw})


def _reset(ctx: Ctx, **kw: Any) -> PasswordReset:
    base = {"parent_id": ctx.parent_id, "token_hash": _h64(), "created_at": NOW,
            "expires_at": NOW + timedelta(minutes=5)}  # fmt: skip
    return PasswordReset(**{**base, **kw})


Factory = Callable[..., Base]
EARLIER = NOW - timedelta(minutes=1)
CASES: list[tuple[str, Factory, dict[str, Any], str]] = [
    # parent
    ("parent.locale", _parent, {"locale": "fr"}, "ck_parent_locale"),
    ("parent.role child-view is not an account role", _parent, {"role": "child-view"}, "ck_parent_role"),
    ("parent.failed_logins", _parent, {"failed_logins": -1}, "ck_parent_failed_logins_nonneg"),
    ("parent.email_hash length", _parent, {"email_hash": "a" * 63}, "ck_parent_email_hash_len"),
    (
        "parent.display name required",
        _parent,
        {"account_name_enc": None},
        r"NOT NULL constraint failed: parent\.account_name_enc",
    ),
    # child
    # birth_year is AES-GCM since T-051: no range CHECK any more, the 3-17 rule runs before the insert
    (
        "child.birth year required",
        _child,
        {"birth_year_enc": None},
        r"NOT NULL constraint failed: child\.birth_year_enc",
    ),
    ("child.age_preset", _child, {"age_preset": "16-18"}, "ck_child_age_preset"),
    ("child.parent FK", _child, {"parent_id": uuid.uuid4()}, "FOREIGN KEY"),
    # device
    ("device.fingerprint length", _device, {"fingerprint_hash": "f" * 63}, "ck_device_fingerprint_hash_len"),
    ("device.pubkey length", _device, {"agent_pubkey": b"k" * 31}, "ck_device_agent_pubkey_len"),
    ("device.status", _device, {"status": "lost"}, "ck_device_status"),
    # enroll_code
    ("enroll.code_hash length", _enroll, {"code_hash": "c" * 63}, "ck_enroll_code_code_hash_len"),
    ("enroll.expires <= created", _enroll, {"expires_at": NOW}, "ck_enroll_code_expires_after_created"),
    ("enroll.used before created", _enroll, {"used_at": EARLIER}, "ck_enroll_code_used_after_created"),
    # policy
    ("policy.version", _policy, {"version": 0}, "ck_policy_version_positive"),
    ("policy.signature length", _policy, {"signature": b"s" * 63}, "ck_policy_signature_len"),
    ("policy.expires <= issued", _policy, {"expires_at": NOW}, "ck_policy_expires_after_issued"),
    # usage_event
    ("event.type", _event, {"type": "page_view"}, "ck_usage_event_type"),
    ("event.duration < 0", _event, {"duration_sec": -1}, "ck_usage_event_duration_range"),
    ("event.duration > 1 day", _event, {"duration_sec": 86401}, "ck_usage_event_duration_range"),
    ("event.subject empty", _event, {"subject": ""}, "ck_usage_event_subject_format"),
    ("event.subject full URL", _event, {"subject": "https://video.example/watch"}, "ck_usage_event_subject_format"),
    ("event.subject path", _event, {"subject": "video.example/watch"}, "ck_usage_event_subject_format"),
    ("event.subject query", _event, {"subject": "video.example?v=1"}, "ck_usage_event_subject_format"),
    ("event.subject fragment", _event, {"subject": "video.example#t"}, "ck_usage_event_subject_format"),
    ("event.subject too long", _event, {"subject": "a" * 254}, "ck_usage_event_subject_format"),
    ("event.device FK", _event, {"device_id": uuid.uuid4()}, "FOREIGN KEY"),
    # child_request
    ("request.more_time without minutes", _more_time, {"minutes": None}, "ck_child_request_more_time_minutes"),
    ("request.more_time 0 minutes", _more_time, {"minutes": 0}, "ck_child_request_more_time_minutes"),
    ("request.more_time 241 minutes", _more_time, {"minutes": 241}, "ck_child_request_more_time_minutes"),
    ("request.reason value", _more_time, {"reason": "bored"}, "ck_child_request_reason"),
    ("request.kind", _more_time, {"kind": "free_time", "reason": None, "minutes": None}, "ck_child_request_kind"),
    ("request.status", _more_time, {"status": "ignored", "decided_at": NOW}, "ck_child_request_status"),
    ("request.approved without decided_at", _more_time, {"status": "approved"}, "ck_child_request_decided_consistent"),
    ("request.pending with decided_at", _more_time, {"decided_at": NOW}, "ck_child_request_decided_consistent"),
    (
        "request.decided before created",
        _more_time,
        {"status": "approved", "decided_at": EARLIER},
        "ck_child_request_decided_after_created",
    ),
    ("request.wrong_block without subject", _wrong_block, {"subject": None}, "ck_child_request_wrong_block_subject"),
    ("request.wrong_block with reason", _wrong_block, {"reason": "homework"}, "ck_child_request_reason_only_more_time"),
    ("request.wrong_block with minutes", _wrong_block, {"minutes": 500}, "ck_child_request_minutes_only_more_time"),
    (
        "request.subject full URL",
        _wrong_block,
        {"subject": "https://game.example/play"},
        "ck_child_request_subject_format",
    ),
    # command
    ("command.kind", _command, {"kind": "reboot"}, "ck_command_kind"),
    ("command.status", _command, {"status": "lost"}, "ck_command_status"),
    ("command.acked without acked_at", _command, {"status": "acked"}, "ck_command_acked_consistent"),
    ("command.pending with acked_at", _command, {"acked_at": NOW}, "ck_command_acked_consistent"),
    ("command.result", _command, {"status": "acked", "acked_at": NOW, "result": "ok"}, "ck_command_result"),
    ("command.result without ack", _command, {"result": "done"}, "ck_command_result_needs_ack"),
    ("command.child FK", _command, {"child_id": uuid.uuid4()}, "FOREIGN KEY"),
    ("command.issuer FK", _command, {"created_by": uuid.uuid4()}, "FOREIGN KEY"),
    # audit_log
    ("audit.actor_role", _audit, {"actor_role": "child-view"}, "ck_audit_log_actor_role"),
    ("audit.parent without actor_id", _audit, {"actor_id": None}, "ck_audit_log_actor_required"),
    ("audit.hash length", _audit, {"hash": os.urandom(31)}, "ck_audit_log_hash_len"),
    ("audit.prev_hash length", _audit, {"prev_hash": os.urandom(31)}, "ck_audit_log_prev_hash_len"),
    # session / refresh_token
    ("session.id_hash length", _session, {"id_hash": "s" * 63}, "ck_session_id_hash_len"),
    ("refresh.token_hash length", _refresh, {"token_hash": "t" * 63}, "ck_refresh_token_token_hash_len"),
    # signup_request / password_reset (T-085 §3.13, §3.18)
    ("signup.email_hash length", _signup, {"email_hash": "a" * 63}, "ck_signup_request_email_hash_len"),
    ("signup.token_hash length", _signup, {"token_hash": "t" * 63}, "ck_signup_request_token_hash_len"),
    ("signup.locale", _signup, {"locale": "fr"}, "ck_signup_request_locale"),
    ("signup.expires <= created", _signup, {"expires_at": NOW}, "ck_signup_request_expires_after_created"),
    (
        "signup.used before created",
        _signup,
        {"used_at": EARLIER, "email_enc": None},
        "ck_signup_request_used_after_created",
    ),
    ("signup.used keeps the email", _signup, {"used_at": NOW}, "ck_signup_request_used_clears_email"),
    ("reset.token_hash length", _reset, {"token_hash": "t" * 63}, "ck_password_reset_token_hash_len"),
    ("reset.expires <= created", _reset, {"expires_at": NOW}, "ck_password_reset_expires_after_created"),
    ("reset.used before created", _reset, {"used_at": EARLIER}, "ck_password_reset_used_after_created"),
    ("reset.parent FK", _reset, {"parent_id": uuid.uuid4()}, "FOREIGN KEY"),
    # daily_rollup
    ("rollup.type", _rollup, {"type": "page_view"}, "ck_daily_rollup_type"),
    ("rollup.total_sec", _rollup, {"total_sec": -1}, "ck_daily_rollup_total_sec_nonneg"),
    ("rollup.count", _rollup, {"count": -1}, "ck_daily_rollup_count_nonneg"),
    ("rollup.subject full URL", _rollup, {"subject": "https://video.example/watch"}, "ck_daily_rollup_subject_format"),
]


def _insert(engine: Engine, *rows: Base) -> None:
    """Insert rows in one transaction that is always rolled back (cases stay independent)."""
    with Session(engine) as s:
        try:
            s.add_all(rows)
            s.flush()
        finally:
            s.rollback()


@pytest.mark.parametrize(("factory", "override", "constraint"), [c[1:] for c in CASES], ids=[c[0] for c in CASES])
def test_bad_row_is_rejected_by_the_named_constraint(
    migrated_engine: Engine, ctx: Ctx, factory: Factory, override: dict[str, Any], constraint: str
) -> None:
    _insert(migrated_engine, factory(ctx))  # positive control: the valid row is accepted
    with pytest.raises(IntegrityError, match=constraint):
        _insert(migrated_engine, factory(ctx, **override))


def test_valid_subjects_are_accepted(migrated_engine: Engine, ctx: Ctx) -> None:
    for subject in ("youtube.com", "minecraft.exe", "Microsoft Teams", "a", "a" * 253, "example-game.test"):
        _insert(migrated_engine, _event(ctx, subject=subject))


def test_one_active_device_per_fingerprint(migrated_engine: Engine, ctx: Ctx) -> None:
    fp = _h64()
    with pytest.raises(IntegrityError, match=r"UNIQUE constraint failed: device\.fingerprint_hash"):
        _insert(migrated_engine, _device(ctx, fingerprint_hash=fp), _device(ctx, fingerprint_hash=fp))


def test_revoked_device_does_not_block_pairing_again(migrated_engine: Engine, ctx: Ctx) -> None:
    fp = _h64()
    _insert(migrated_engine, _device(ctx, fingerprint_hash=fp, status="revoked"), _device(ctx, fingerprint_hash=fp))


def test_audit_chain_cannot_fork(migrated_engine: Engine, ctx: Ctx) -> None:
    prev = os.urandom(32)
    with pytest.raises(IntegrityError, match=r"UNIQUE constraint failed: audit_log\.prev_hash"):
        _insert(migrated_engine, _audit(ctx, prev_hash=prev), _audit(ctx, prev_hash=prev))


def test_policy_version_is_unique_per_child(migrated_engine: Engine, ctx: Ctx) -> None:
    with pytest.raises(IntegrityError, match=r"UNIQUE constraint failed: policy\.child_id, policy\.version"):
        _insert(migrated_engine, _policy(ctx, version=7), _policy(ctx, version=7))


def test_f5_signup_and_reset_token_hashes_are_unique(migrated_engine: Engine, ctx: Ctx) -> None:
    token = _h64()
    with pytest.raises(IntegrityError, match=r"UNIQUE constraint failed: signup_request\.token_hash"):
        _insert(migrated_engine, _signup(ctx, token_hash=token), _signup(ctx, token_hash=token))
    with pytest.raises(IntegrityError, match=r"UNIQUE constraint failed: password_reset\.token_hash"):
        _insert(migrated_engine, _reset(ctx, token_hash=token), _reset(ctx, token_hash=token))


def test_f5_signup_rows_of_one_address_are_allowed(migrated_engine: Engine, ctx: Ctx) -> None:
    """``email_hash`` is indexed, not unique: the per-address limit counts several rows (§3.18)."""
    email_hash = _h64()
    _insert(migrated_engine, _signup(ctx, email_hash=email_hash), _signup(ctx, email_hash=email_hash))
