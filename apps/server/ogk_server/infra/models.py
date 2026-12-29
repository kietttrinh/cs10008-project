"""SQLAlchemy 2.0 models following the ERD in docs/02_ARCHITECTURE.md §5 (CHECK, UNIQUE, CASCADE, indexes).

Owner: SV-Server · Task: T-006

Conventions shared by every table
---------------------------------
- Every table inherits ``Base``; its ``naming_convention`` keeps constraint names stable for Alembic.
- Time: every timestamp column uses ``UTCDateTime`` — written as UTC, always read back as an aware
  UTC datetime; naive datetimes are rejected (SQLite stores no time zone).
- ``*_enc`` columns: AES-256-GCM, stored as ``base64(nonce 12 B + ciphertext + tag 16 B)``,
  AAD = ``"table:column:row_id"`` (04_SECURITY_CIA §4.1).
  Length = 4 * ceil((28 + n) / 3), where n is the plaintext size in UTF-8 BYTES, not characters.
- ``*_hash`` columns: HMAC-SHA256 (email) or SHA-256 (tokens, sessions, fingerprint, pairing code),
  always 64 hex characters.
- ``length(...)`` CHECKs exist because SQLite ignores the length in ``String(n)``.
- SQLite: ``PRAGMA foreign_keys=ON`` MUST be set on every connection, otherwise ON DELETE CASCADE
  does nothing (see ``enable_sqlite_foreign_keys`` at the end of this file).
- Portable SQL only (SQLite in the lab, PostgreSQL in production — docs/02 §2): no SQLite-only
  functions in CHECKs.

Additions to the ERD (required by the docs but not drawn in the diagram)
------------------------------------------------------------------------
- ``enroll_code``: 8-character pairing code, stored hashed, valid 10 minutes, single use (02 §7.1, 410/409).
- ``policy.kid``: signing key id, so the agent picks the right key during key rotation (04 §5.4).
- ``command.created_by``: who sent the command, so the child is told who decided (NT4).
- ``parent.account_name_enc``: the parent's display name shown to the child for NT4 (never the email/id).
- ``signup_request``, ``password_reset``: one-time mail links of parent signup and password reset
  (spec T-085 §3.13, §3.18); only ``SHA-256(token)`` is stored, rows are deleted 24 h after creation.
- ``recovery_code``: single-use codes for a parent who lost the authenticator (T-099); hashes only.
"""

import uuid
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import (
    DDL,
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    event,
    false,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Dialect, Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

# ---------------------------------------------------------------------------
# Allowed values: one source of truth for the CHECKs here and the Pydantic schemas of the API
# ---------------------------------------------------------------------------
LOCALES = ("vi", "en")
# Roles of ACCOUNTS (parents and admins log in to the web dashboard the same way, so the role must be
# stored). `child-view` is deliberately absent: the child has no account. It is a runtime actor derived
# from the device access token (tray → service → server), read-only and limited to that device's child.
# See docs/specs/T-006.md §3 "Roles and actors".
PARENT_ROLES = ("parent", "admin")
AGE_PRESETS = ("6-11", "12-15", "custom")  # the brief only requires 6-11
DEVICE_STATUSES = ("active", "revoked")
EVENT_TYPES = (  # exactly the 9 types of the brief, section F3
    "app_start",
    "app_stop",
    "domain_query",
    "blocked_app",
    "blocked_domain",
    "quota_warning",
    "locked",
    "unlock_request",
    "override_granted",
)
REQUEST_KINDS = ("more_time", "wrong_block")
REQUEST_STATUSES = ("pending", "approved", "rejected")
REQUEST_REASONS = ("homework", "unfinished", "other")
REQUEST_DECISION_CODES = ("by_parent", "expired")  # who or what ended the request (T-048)
# 02 §4.5; `request_decided` (T-048) is stored before the agent's registry knows it (messages.REQUEST_DECIDED)
COMMAND_KINDS = ("lock", "unlock", "add_minutes", "purge", "refresh_policy", "request_decided")
COMMAND_STATUSES = ("pending", "acked", "expired")
COMMAND_RESULTS = ("done", "rejected")  # what the agent answered in its ack
AUDIT_ACTOR_ROLES = ("parent", "admin", "system")  # system = automatic worker
SUBJECT_MAX = 253  # same limit as ogk_core.domain.events.UsageEvent.subject (max DNS name length)
URL_ONLY_CHARS = "/?#:"  # appear in URLs, never in an app name or an eTLD+1


def _in(column: str, values: tuple[str, ...]) -> str:
    """Build a CHECK expression of the form: column IN ('a', 'b')."""
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _subject_format(column: str) -> str:
    """CHECK for ``subject``: an app name or eTLD+1 only, never a full URL (NT2, CLAUDE.md forbidden list 1).

    Defence in depth: the agent input is already validated by the Pydantic pattern in
    ``ogk_core.domain.events``. ``LIKE`` keeps it portable (SQLite has no built-in REGEXP).
    """
    no_url = "".join(f" AND {column} NOT LIKE '%{ch}%'" for ch in URL_ONLY_CHARS)
    return f"length({column}) BETWEEN 1 AND {SUBJECT_MAX}{no_url}"


def _utcnow() -> datetime:
    return datetime.now(UTC)


# Plain JSON on SQLite, JSONB (faster, indexable) on PostgreSQL
JsonType = JSON().with_variant(JSONB(), "postgresql")


class UTCDateTime(TypeDecorator[datetime]):
    """Timezone-safe timestamp: stored as UTC, always read back as an aware UTC datetime.

    SQLite has no time zone type: plain ``DateTime(timezone=True)`` silently drops the offset
    (10:00+07:00 would be stored as 10:00) and returns naive values. Naive input is rejected
    so a forgotten ``tzinfo`` fails loudly instead of shifting data by hours.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("naive datetime rejected: pass an aware datetime (UTC)")
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(table_name)s_%(column_0_N_name)s",
            "uq": "uq_%(table_name)s_%(column_0_N_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )


# ---------------------------------------------------------------------------
# PARENT (parent and admin accounts)
# ---------------------------------------------------------------------------
class Parent(Base):
    __tablename__ = "parent"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    locale: Mapped[str] = mapped_column(String(2), nullable=False, default="vi", server_default="vi")
    email_enc: Mapped[str] = mapped_column(String(400), nullable=False)  # email ≤ 254 B → 376 chars
    email_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    # Display name the parent chooses (e.g. "Mẹ"), AES-256-GCM like child.display_name_enc. It is what the
    # child sees for NT4 ("Rule set by Mẹ": policy set_by.display, issuer of a command) — the email or the
    # id is never shown. Plaintext length is limited in Pydantic at registration (T-050).
    account_name_enc: Mapped[str] = mapped_column(String(400), nullable=False)
    pw_hash: Mapped[str] = mapped_column(String(255), nullable=False)  # argon2id ≈ 97 characters
    totp_secret_enc: Mapped[str | None] = mapped_column(String(128))  # NULL = TOTP not enabled
    totp_enabled_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    totp_last_step: Mapped[int | None] = mapped_column(Integer)  # unix time // 30 of the last code used (T-099)
    # The second factor's own counter and lock: a password reset or unlock-parent never touches them (T-085 §3.14).
    totp_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    totp_locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime())
    failed_logins: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime())
    role: Mapped[str] = mapped_column(String(10), nullable=False, default="parent", server_default="parent")
    # Phase 1 of account deletion (T-046, T-085 §3.10 item 2): set when the parent or the
    # operator deletes the account. It cannot log in; its data is erased at once (T-125: ``pw_hash`` = "erased"),
    # and the retention job deletes the row once every device is revoked.
    deletion_requested_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    __table_args__ = (
        CheckConstraint(_in("locale", LOCALES), name="locale"),
        CheckConstraint(_in("role", PARENT_ROLES), name="role"),
        CheckConstraint("failed_logins >= 0", name="failed_logins_nonneg"),
        CheckConstraint("length(email_hash) = 64", name="email_hash_len"),
        Index(  # phase 2 scans only the marked accounts
            "ix_parent_deletion_requested_at",
            "deletion_requested_at",
            postgresql_where=text("deletion_requested_at IS NOT NULL"),
            sqlite_where=text("deletion_requested_at IS NOT NULL"),
        ),
    )


# ---------------------------------------------------------------------------
# CHILD
# ---------------------------------------------------------------------------
class Child(Base):
    __tablename__ = "child"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    parent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("parent.id", ondelete="CASCADE"), nullable=False, index=True
    )
    display_name_enc: Mapped[str] = mapped_column(String(400), nullable=False)
    # The year as a decimal string, AES-256-GCM like every *_enc column (T-084 D7, T-051): 4 bytes → 44
    # characters. Purpose stated in PRIVACY.md; the 3–17 age rule is checked before the insert.
    birth_year_enc: Mapped[str] = mapped_column(String(64), nullable=False)
    age_preset: Mapped[str] = mapped_column(String(10), nullable=False, default="6-11", server_default="6-11")
    # "Delete all my child's data" (T-046, net review I1): set when the request commits, cleared by the last
    # batch that deletes the child's events. While set, the child's uploads are refused and no rollup is built.
    history_clearing_since: Mapped[datetime | None] = mapped_column(UTCDateTime())

    __table_args__ = (CheckConstraint(_in("age_preset", AGE_PRESETS), name="age_preset"),)


# ---------------------------------------------------------------------------
# DEVICE
# ---------------------------------------------------------------------------
class Device(Base):
    __tablename__ = "device"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    # The owner (T-084 §3.1, T-094): a PC belongs to the family, not to one child, so deleting a child
    # never deletes a PC its sibling still uses. Which children it serves is in `device_profile`.
    parent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("parent.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # SHA256(MachineGuid || install_salt): the raw MAC/serial is never stored (NT2, 02 §7.1)
    fingerprint_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    agent_pubkey: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # Ed25519
    hostname_enc: Mapped[str | None] = mapped_column(String(128))  # /enroll does not send the hostname
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime())
    status: Mapped[str] = mapped_column(String(10), nullable=False, default="active", server_default="active")
    # Health snapshot of the last heartbeat (T-012, PRIVACY.md §2): overwritten each time, no history,
    # no usage data. NULL until the first heartbeat. Bounds are enforced by the `Heartbeat` model. The
    # policy version is per child, so it lives on `device_profile` (T-012 Q7, T-094).
    agent_version: Mapped[str | None] = mapped_column(String(32))
    last_flags: Mapped[list[str] | None] = mapped_column(JsonType)  # sorted HeartbeatFlag values

    __table_args__ = (
        CheckConstraint(_in("status", DEVICE_STATUSES), name="status"),
        CheckConstraint("length(fingerprint_hash) = 64", name="fingerprint_hash_len"),
        CheckConstraint("length(agent_pubkey) = 32", name="agent_pubkey_len"),
        # One machine has at most one ACTIVE row; a revoked row does not block pairing again
        Index(
            "uq_device_fingerprint_active",
            "fingerprint_hash",
            unique=True,
            postgresql_where=text("status = 'active'"),
            sqlite_where=text("status = 'active'"),
        ),
    )


# ---------------------------------------------------------------------------
# DEVICE_PROFILE (T-084 §3.1, T-094): which children a PC serves
# ---------------------------------------------------------------------------
class DeviceProfile(Base):
    """One child bound to one PC. Application rule: the child's parent owns the device (same family).

    No Windows account name or SID: the account → child map stays on the PC (T-084 §3.4).
    """

    __tablename__ = "device_profile"

    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=_utcnow)
    # The child's policy version the PC last reported (T-012 Q7): spot a PC stuck on an old policy.
    last_policy_version: Mapped[int | None] = mapped_column(Integer)
    # "An's PC 1" on the dashboard: fixed while bound, the smallest free one for a new PC (T-095 D3).
    pc_number: Mapped[int] = mapped_column(Integer, nullable=False)

    __table_args__ = (
        CheckConstraint("last_policy_version IS NULL OR last_policy_version >= 0", name="last_policy_version"),
        CheckConstraint("pc_number >= 1", name="pc_number"),
        UniqueConstraint("child_id", "pc_number"),
        Index("ix_device_profile_child_id", "child_id"),  # fan-out, purge, the child's device list
    )


# ---------------------------------------------------------------------------
# DEVICE_REMOVAL (T-084 §3.10, T-094): a child the PC must still erase
# ---------------------------------------------------------------------------
class DeviceRemoval(Base):
    """Drives the signed ``deprovision`` command until the PC reports ``done``.

    ``child_id`` has **no** foreign key: the row must outlive the deletion of the child. The command
    is rebuilt from ``last_cmd_id`` + ``last_issued_at`` (same bytes until it expires, D2);
    ``rejected_at`` delays the next try after a refusal (D3).
    """

    __tablename__ = "device_removal"

    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    child_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    last_cmd_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    last_issued_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    rejected_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    done_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    __table_args__ = (CheckConstraint("(last_cmd_id IS NULL) = (last_issued_at IS NULL)", name="last_cmd_consistent"),)


# ---------------------------------------------------------------------------
# HISTORY_PURGE (T-046): a PC that must still clear a child's queued data
# ---------------------------------------------------------------------------
class HistoryPurge(Base):
    """Drives the signed ``purge`` after "Delete all my child's data" until the PC reports ``done``.

    The row is deleted on ``done``, so "uploads of this child from this PC are refused" is "a row
    exists" (the ingest gate). Unlike ``device_removal`` the child has a foreign key: deleting the child
    unbinds it, and the ``deprovision`` erases more. Delivery as ``device_removal`` (T-094 D2, D3).
    """

    __tablename__ = "history_purge"

    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), primary_key=True)
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), primary_key=True)
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    last_cmd_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    last_issued_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    rejected_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    __table_args__ = (CheckConstraint("(last_cmd_id IS NULL) = (last_issued_at IS NULL)", name="last_cmd_consistent"),)


# ---------------------------------------------------------------------------
# ENROLL_CODE (addition to the ERD)
# ---------------------------------------------------------------------------
class EnrollCode(Base):
    """8-character Crockford Base32 pairing code: stored only as a hash, valid 10 minutes, single use."""

    __tablename__ = "enroll_code"

    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=_utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())  # set → 409 on reuse

    __table_args__ = (
        CheckConstraint("length(code_hash) = 64", name="code_hash_len"),
        CheckConstraint("expires_at > created_at", name="expires_after_created"),
        CheckConstraint("used_at IS NULL OR used_at >= created_at", name="used_after_created"),
    )


# ---------------------------------------------------------------------------
# SIGNUP_REQUEST, PASSWORD_RESET (T-085: one-time links sent by mail)
# ---------------------------------------------------------------------------
class SignupRequest(Base):
    """A signup link (15 minutes, single use). No FK: the parent row does not exist yet (§3.18)."""

    __tablename__ = "signup_request"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)  # AAD row id of email_enc
    email_hash: Mapped[str] = mapped_column(String(64), nullable=False)  # HMAC, not unique: per-address limit
    email_enc: Mapped[str | None] = mapped_column(String(400))  # set to NULL when the link is used
    locale: Mapped[str] = mapped_column(String(2), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)  # SHA-256(token)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    __table_args__ = (
        CheckConstraint("length(email_hash) = 64", name="email_hash_len"),
        CheckConstraint("length(token_hash) = 64", name="token_hash_len"),
        CheckConstraint(_in("locale", LOCALES), name="locale"),
        CheckConstraint("expires_at > created_at", name="expires_after_created"),
        CheckConstraint("used_at IS NULL OR used_at >= created_at", name="used_after_created"),
        CheckConstraint("used_at IS NULL OR email_enc IS NULL", name="used_clears_email"),
        Index("ix_signup_request_email_hash_created_at", "email_hash", "created_at"),  # per-address limit
        Index("ix_signup_request_created_at", "created_at"),  # server-wide quota, 24-hour sweep
    )


class PasswordReset(Base):
    """A password reset link (5 minutes, single use); deleted with its parent (§3.13)."""

    __tablename__ = "password_reset"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    parent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("parent.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)  # SHA-256(token)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    __table_args__ = (
        CheckConstraint("length(token_hash) = 64", name="token_hash_len"),
        CheckConstraint("expires_at > created_at", name="expires_after_created"),
        CheckConstraint("used_at IS NULL OR used_at >= created_at", name="used_after_created"),
        Index("ix_password_reset_parent_id_created_at", "parent_id", "created_at"),  # per-account limit
        Index("ix_password_reset_created_at", "created_at"),  # server-wide quota, 24-hour sweep
    )


# ---------------------------------------------------------------------------
# POLICY
# ---------------------------------------------------------------------------
class Policy(Base):
    """Every rule change by a parent = a new row with version + 1 (old rows are never UPDATEd)."""

    __tablename__ = "policy"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    body: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False)
    signature: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # Ed25519(JCS(body))
    kid: Mapped[str] = mapped_column(String(32), nullable=False)  # addition to the ERD, e.g. "srv-2026-10"
    issued_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)  # parent/admin id

    __table_args__ = (
        # No duplicate versions; also the index for "latest policy of a child"
        UniqueConstraint("child_id", "version"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("length(signature) = 64", name="signature_len"),
        CheckConstraint("expires_at > issued_at", name="expires_after_issued"),
    )


# ---------------------------------------------------------------------------
# USAGE_EVENT
# ---------------------------------------------------------------------------
class UsageEvent(Base):
    """Exactly the 7 fields of F3 + eid (idempotency key, UUIDv7 generated by the agent).

    child_id must be taken from the device of the access token, NEVER trusted from the agent's body.
    """

    __tablename__ = "usage_event"

    eid: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)  # no default: the agent generates it
    ts: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), nullable=False)
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False)
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)  # app name or eTLD+1
    duration_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    policy_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)

    __table_args__ = (
        CheckConstraint(_in("type", EVENT_TYPES), name="type"),
        CheckConstraint("duration_sec BETWEEN 0 AND 86400", name="duration_range"),
        CheckConstraint(_subject_format("subject"), name="subject_format"),
        Index("ix_usage_event_child_id_ts", "child_id", "ts"),  # dashboard
        Index("ix_usage_event_ts", "ts"),  # 90-day retention job
        Index("ix_usage_event_device_id", "device_id"),  # CASCADE when a device is deleted
    )


# ---------------------------------------------------------------------------
# CHILD_REQUEST
# ---------------------------------------------------------------------------
class ChildRequest(Base):
    """The "Ask for more time" and "I think this was blocked by mistake" buttons (NT3).

    ``eid`` is generated by the agent (UUIDv7), like ``usage_event.eid``: a retried POST /requests
    hits the primary key instead of creating a second request (idempotency).
    ``device_id``/``child_id`` come from the access token, never from the request body.
    ``device_id`` says which device receives the ``add_minutes`` command when approved.
    """

    __tablename__ = "child_request"

    eid: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)  # no default: the agent generates it
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False)
    device_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("device.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    subject: Mapped[str | None] = mapped_column(String(255))  # app/domain the child thinks is wrongly blocked
    minutes: Mapped[int | None] = mapped_column(Integer)  # extra minutes asked for
    reason: Mapped[str | None] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(10), nullable=False, default="pending", server_default="pending")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=_utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    decision_code: Mapped[str | None] = mapped_column(String(16))  # by_parent | expired; NULL while pending
    # The command that carries the decision to the PC (T-048); NULL when there was no PC to send it to.
    cmd_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("command.id", ondelete="SET NULL"))
    # The one `not_delivered` follow-up of an approval whose `add_minutes` expired unacked (T-048 §2.3).
    notice_cmd_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("command.id", ondelete="SET NULL"))

    __table_args__ = (
        CheckConstraint(_in("reason", REQUEST_REASONS), name="reason"),
        CheckConstraint(_in("kind", REQUEST_KINDS), name="kind"),
        CheckConstraint(_in("status", REQUEST_STATUSES), name="status"),
        # Asking for time needs a sensible number of minutes; a wrong-block report must say what.
        # "minutes IS NOT NULL" is required: without it NULL BETWEEN … is NULL and the CHECK passes.
        CheckConstraint(
            "kind <> 'more_time' OR (minutes IS NOT NULL AND minutes BETWEEN 1 AND 240)",
            name="more_time_minutes",
        ),
        CheckConstraint("kind = 'more_time' OR minutes IS NULL", name="minutes_only_more_time"),
        CheckConstraint("kind <> 'wrong_block' OR subject IS NOT NULL", name="wrong_block_subject"),
        CheckConstraint("kind = 'more_time' OR reason IS NULL", name="reason_only_more_time"),
        CheckConstraint(f"subject IS NULL OR ({_subject_format('subject')})", name="subject_format"),
        # Pending ⇔ no decision time yet
        CheckConstraint(
            "(status = 'pending' AND decided_at IS NULL) OR (status <> 'pending' AND decided_at IS NOT NULL)",
            name="decided_consistent",
        ),
        CheckConstraint("decided_at IS NULL OR decided_at >= created_at", name="decided_after_created"),
        CheckConstraint(
            "(status = 'pending' AND decision_code IS NULL) OR (status <> 'pending'"
            f" AND decision_code IS NOT NULL AND {_in('decision_code', REQUEST_DECISION_CODES)})",
            name="decision_code_consistent",
        ),
        # One pending "more time" per child, whichever PC sent it (T-048 D4): one tap never grants twice.
        Index(
            "ux_child_request_one_pending_more_time",
            "child_id",
            unique=True,
            postgresql_where=text("kind = 'more_time' AND status = 'pending'"),
            sqlite_where=text("kind = 'more_time' AND status = 'pending'"),
        ),
        Index("ix_child_request_child_id_status", "child_id", "status"),
        Index("ix_child_request_created_at", "created_at"),
    )


# ---------------------------------------------------------------------------
# COMMAND
# ---------------------------------------------------------------------------
class Command(Base):
    """Urgent command. When sent: issued_at = created_at, not_after = created_at + 5 minutes, then signed.

    ``created_by`` records who sent it (NT4: the child is told who locked the PC). NULL means a
    system-issued command, or an issuer account that has since been deleted (the command is kept).
    """

    __tablename__ = "command"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), nullable=False)
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    args: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False, default=dict)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("parent.id", ondelete="SET NULL"), index=True)
    # The sender's display name, AES-GCM like ``parent.account_name_enc``. Copied here so the signed
    # command can be rebuilt byte for byte after the parent renames or deletes the account. NULL = system.
    actor_display_enc: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=_utcnow)
    not_after: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    acked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    status: Mapped[str] = mapped_column(String(10), nullable=False, default="pending", server_default="pending")
    result: Mapped[str | None] = mapped_column(String(10))  # the agent's answer; NULL until acked
    code: Mapped[str | None] = mapped_column(String(32))  # reason code of the answer, e.g. "gate_closed"

    __table_args__ = (
        CheckConstraint(_in("kind", COMMAND_KINDS), name="kind"),
        CheckConstraint(_in("status", COMMAND_STATUSES), name="status"),
        CheckConstraint(
            "(status = 'acked' AND acked_at IS NOT NULL) OR (status <> 'acked' AND acked_at IS NULL)",
            name="acked_consistent",
        ),
        CheckConstraint(_in("result", COMMAND_RESULTS), name="result"),
        CheckConstraint("result IS NULL OR status = 'acked'", name="result_needs_ack"),
        Index("ix_command_device_id_status_not_after", "device_id", "status", "not_after"),  # heartbeat
    )


# ---------------------------------------------------------------------------
# AUDIT_LOG
# ---------------------------------------------------------------------------
class AuditLog(Base):
    """Audit log: append-only, with a hash chain.

    hash = SHA256(prev_hash || JCS(row content)); the first row has prev_hash = 32 zero bytes.
    - No FK CASCADE: deleting a parent/child must NOT delete the log.
    - Never UPDATE/DELETE this table: two triggers refuse both with "audit_log is append-only" (T-047,
      ``AUDIT_TRIGGERS_SQLITE`` / ``AUDIT_TRIGGERS_POSTGRESQL`` below; the Alembic revisions carry a copy).
      They stop bugs and SQL injection, not someone who can drop them: the hash chain covers that.
      The one exception is the 1-year retention (T-046 D3): the DELETE trigger lets through rows older
      than 364 days by the database clock, and the job leaves a chained ``audit.retention_pruned`` row.
    - old_value/new_value never contain usage data, passwords, emails or secrets.
    """

    __tablename__ = "audit_log"

    # BIGINT on PostgreSQL; SQLite only auto-increments an exact "INTEGER PRIMARY KEY"
    seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    # Set in Python (no server_default) because ts is part of the hashed content
    ts: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)  # no FK; None when role = system
    actor_role: Mapped[str] = mapped_column(String(16), nullable=False)
    ip: Mapped[str | None] = mapped_column(String(45))  # longest IPv6 text form is 45 characters
    action: Mapped[str] = mapped_column(String(64), nullable=False)  # e.g. "policy_updated"
    target: Mapped[str] = mapped_column(String(64), nullable=False)  # e.g. "child:<uuid>"
    old_value: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    new_value: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    prev_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)

    __table_args__ = (
        CheckConstraint(_in("actor_role", AUDIT_ACTOR_ROLES), name="actor_role"),
        CheckConstraint("actor_role = 'system' OR actor_id IS NOT NULL", name="actor_required"),
        CheckConstraint("length(prev_hash) = 32", name="prev_hash_len"),
        CheckConstraint("length(hash) = 32", name="hash_len"),
        # Each row has exactly one successor → the chain cannot fork under concurrent writes
        Index("uq_audit_log_prev_hash", "prev_hash", unique=True),
        Index("ix_audit_log_actor_id_ts", "actor_id", "ts"),
        Index("ix_audit_log_target_ts", "target", "ts"),  # the child's "What my parents changed" tab
        Index("ix_audit_log_target_seq", "target", "seq"),  # audit page: keyset paging by seq without a sort (T-047)
    )


# Append-only triggers (F4.4, T-047). The migrations ``audit_log_append_only`` and ``retention_purge``
# (T-046, the relaxed DELETE trigger) carry the same text (revisions stay free of app imports);
# test_migrations compares the two paths. A row younger than 364 days by the database clock can never
# be deleted; the retention job deletes at 365 days by the application clock (T-046 D3).
AUDIT_APPEND_ONLY_MESSAGE = "audit_log is append-only"
AUDIT_TRIGGERS_SQLITE = (
    "CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
    "CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
    "WHEN OLD.ts >= datetime('now', '-364 days') "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
)
AUDIT_TRIGGERS_POSTGRESQL = (
    "CREATE FUNCTION audit_log_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
    "RAISE EXCEPTION 'audit_log is append-only' USING ERRCODE = 'integrity_constraint_violation'; END $$",
    "CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log "
    "FOR EACH ROW EXECUTE FUNCTION audit_log_refuse_change()",
    "CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
    "FOR EACH ROW WHEN (OLD.ts >= now() - interval '364 days') EXECUTE FUNCTION audit_log_refuse_change()",
    "CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log "
    "FOR EACH STATEMENT EXECUTE FUNCTION audit_log_refuse_change()",
)

# The names ``verify-audit`` expects (review #138): a dropped trigger is reported, not silently trusted.
AUDIT_TRIGGER_NAMES = {
    "sqlite": ("audit_log_no_delete", "audit_log_no_update"),
    "postgresql": ("audit_log_no_delete", "audit_log_no_truncate", "audit_log_no_update"),
}

for _stmt in AUDIT_TRIGGERS_SQLITE:
    event.listen(AuditLog.__table__, "after_create", DDL(_stmt).execute_if(dialect="sqlite"))  # type: ignore[no-untyped-call]  # SQLAlchemy leaves DDL() untyped
for _stmt in AUDIT_TRIGGERS_POSTGRESQL:
    event.listen(AuditLog.__table__, "after_create", DDL(_stmt).execute_if(dialect="postgresql"))  # type: ignore[no-untyped-call]


# ---------------------------------------------------------------------------
# SESSION (class named ParentSession to avoid clashing with sqlalchemy.orm.Session)
# ---------------------------------------------------------------------------
class ParentSession(Base):
    """Dashboard login session: the cookie holds the raw id, the DB only its SHA-256. Lifetime 12 h."""

    __tablename__ = "session"

    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    parent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("parent.id", ondelete="CASCADE"), nullable=False, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        index=True,  # cleanup of expired sessions
    )
    csrf_secret: Mapped[str] = mapped_column(String(64), nullable=False)
    # The password was right, the code is still missing (T-099): 5 minutes, opens no parent route.
    mfa_pending: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())

    __table_args__ = (CheckConstraint("length(id_hash) = 64", name="id_hash_len"),)


# ---------------------------------------------------------------------------
# RECOVERY_CODE (T-099: replaces the TOTP code once when the phone is lost)
# ---------------------------------------------------------------------------
class RecoveryCode(Base):
    """SHA-256 of an 80-bit random code. A used code is deleted, so the row count is what is left."""

    __tablename__ = "recovery_code"

    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    parent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("parent.id", ondelete="CASCADE"), nullable=False, index=True
    )

    __table_args__ = (CheckConstraint("length(code_hash) = 64", name="code_hash_len"),)


# ---------------------------------------------------------------------------
# REFRESH_TOKEN
# ---------------------------------------------------------------------------
class RefreshToken(Base):
    """30-day rotating refresh token. An old token sent again → the whole family_id is revoked."""

    __tablename__ = "refresh_token"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)  # SHA256(token)
    device_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("device.id", ondelete="CASCADE"), nullable=False, index=True
    )
    family_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, index=True)  # purge (PRIVACY)
    used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())

    __table_args__ = (CheckConstraint("length(token_hash) = 64", name="token_hash_len"),)


# ---------------------------------------------------------------------------
# DAILY_ROLLUP
# ---------------------------------------------------------------------------
class DailyRollup(Base):
    """Aggregated every 5 minutes so the dashboard reads fast. The ERD has no PK → composite primary key."""

    __tablename__ = "daily_rollup"

    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False)
    day: Mapped[date] = mapped_column(Date, nullable=False)
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    total_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))

    __table_args__ = (
        # Composite key: prevents duplicates (upsert target) and is the (child_id, day, …) index
        PrimaryKeyConstraint("child_id", "day", "type", "subject"),
        CheckConstraint(_in("type", EVENT_TYPES), name="type"),
        CheckConstraint(_subject_format("subject"), name="subject_format"),
        CheckConstraint("total_sec >= 0", name="total_sec_nonneg"),
        CheckConstraint("count >= 0", name="count_nonneg"),
        Index("ix_daily_rollup_day", "day"),  # 90-day retention job
    )


# ---------------------------------------------------------------------------
# SQLite: enable foreign keys on every connection (without it CASCADE does nothing)
# ---------------------------------------------------------------------------
def enable_sqlite_foreign_keys(engine: Engine) -> None:
    """Call once after creating the engine. For an async engine pass ``async_engine.sync_engine``."""

    if engine.dialect.name != "sqlite":
        return

    @event.listens_for(engine, "connect")
    def _set_pragma(dbapi_conn: Any, _record: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA journal_mode=WAL")
        # INSERT OR REPLACE deletes the old row only through the DELETE trigger when this is on, so the
        # audit_log append-only trigger also stops a replace (security review of T-047)
        cur.execute("PRAGMA recursive_triggers=ON")
        # Written out so a driver or build default cannot change them (T-124). FULL, not NORMAL: the agent
        # drops an upload once it is confirmed, so a commit lost in a power cut would be lost for good.
        cur.execute("PRAGMA busy_timeout=10000")
        cur.execute("PRAGMA synchronous=FULL")
        cur.close()
