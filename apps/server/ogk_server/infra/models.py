"""SQLAlchemy models following the ERD in docs/02 §5 (CHECK, UNIQUE, CASCADE, indexes).

Owner: SV-Server · Task: T-006

Model SQLAlchemy 2.0 cho OGK-Server, theo ERD ở docs/02_ARCHITECTURE.md §5.

Quy ước dùng chung cho mọi bảng
-------------------------------
- Mọi bảng kế thừa ``Base``. ``naming_convention`` giúp tên ràng buộc ổn định cho Alembic.
- Thời gian: mọi cột dùng ``UTCDateTime`` — ghi luôn đổi về UTC, đọc ra luôn aware UTC,
  datetime naive bị từ chối (SQLite không lưu múi giờ).
- Cột ``*_enc``: AES-256-GCM, lưu ``base64(nonce 12 B + bản mã + tag 16 B)``,
  AAD = ``"table:column:row_id"`` (04_SECURITY_CIA §4.1).
  Độ dài = 4 * ceil((28 + n_byte) / 3), với n tính theo BYTE UTF-8, không phải ký tự.
- Cột ``*_hash``: HMAC-SHA256 (email) hoặc SHA-256 (token, phiên, fingerprint, mã ghép đôi),
  luôn 64 ký tự hex.
- CHECK ``length(...)`` được thêm cho các cột hash vì SQLite bỏ qua độ dài trong ``String(n)``.
- SQLite: PHẢI bật ``PRAGMA foreign_keys=ON`` cho mỗi kết nối, nếu không ON DELETE CASCADE
  sẽ không chạy (xem ``enable_sqlite_foreign_keys`` ở cuối file).

Bảng ngoài ERD (bổ sung vì tài liệu yêu cầu nhưng ERD chưa vẽ)
--------------------------------------------------------------
- ``enroll_code``: mã ghép đôi 8 ký tự, lưu băm, hạn 10 phút, dùng 1 lần (02 §7.1, API 410/409).
- ``policy.kid``: định danh khóa ký, cần để agent chọn đúng khóa khi xoay khóa (04 §5.4).
"""

import uuid
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import (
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
# Giá trị hợp lệ: một nguồn duy nhất, dùng cho CHECK ở đây và cho Pydantic ở tầng API
# ---------------------------------------------------------------------------
LOCALES = ("vi", "en")
PARENT_ROLES = ("parent", "admin")  # the child views its data on the tray (device token), not via a web session
AGE_PRESETS = ("6-11", "12-15", "custom")  # đề bài chỉ bắt buộc 6-11
DEVICE_STATUSES = ("active", "revoked")
EVENT_TYPES = (  # đúng 9 loại theo đề bài, mục F3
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
COMMAND_KINDS = ("lock", "unlock", "add_minutes", "purge", "refresh_policy")  # 02 §4.5
COMMAND_STATUSES = ("pending", "acked", "expired")
AUDIT_ACTOR_ROLES = ("parent", "admin", "system")  # system = worker tự động
REQUEST_REASONS = ("homework", "unfinished", "other")


def _in(column: str, values: tuple[str, ...]) -> str:
    """Sinh biểu thức CHECK dạng: column IN ('a', 'b')."""
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _utcnow() -> datetime:
    return datetime.now(UTC)


# JSON thường trên SQLite, JSONB (nhanh hơn, đánh chỉ mục được) trên PostgreSQL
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
# PARENT
# ---------------------------------------------------------------------------
class Parent(Base):
    __tablename__ = "parent"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    locale: Mapped[str] = mapped_column(String(2), nullable=False, default="vi", server_default="vi")
    email_enc: Mapped[str] = mapped_column(String(400), nullable=False)  # email ≤ 254 B → 376
    email_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    pw_hash: Mapped[str] = mapped_column(String(255), nullable=False)  # argon2id ≈ 97 ký tự
    totp_secret_enc: Mapped[str | None] = mapped_column(String(128))  # NULL = chưa bật TOTP
    failed_logins: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime())
    role: Mapped[str] = mapped_column(String(10), nullable=False, default="parent", server_default="parent")

    __table_args__ = (
        CheckConstraint(_in("locale", LOCALES), name="locale"),
        CheckConstraint(_in("role", PARENT_ROLES), name="role"),
        CheckConstraint("failed_logins >= 0", name="failed_logins_nonneg"),
        CheckConstraint("length(email_hash) = 64", name="email_hash_len"),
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
    birth_year: Mapped[int] = mapped_column(Integer, nullable=False)  # mục đích ghi ở PRIVACY.md
    age_preset: Mapped[str] = mapped_column(String(10), nullable=False, default="6-11", server_default="6-11")

    __table_args__ = (
        # Khoảng cố định; kiểm tra tuổi chính xác (so với năm hiện tại) làm ở Pydantic
        CheckConstraint("birth_year BETWEEN 2000 AND 2100", name="birth_year_range"),
        CheckConstraint(_in("age_preset", AGE_PRESETS), name="age_preset"),
    )


# ---------------------------------------------------------------------------
# DEVICE
# ---------------------------------------------------------------------------
class Device(Base):
    __tablename__ = "device"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False, index=True)
    # SHA256(MachineGuid || salt_cài_đặt): không lưu MAC/serial thô (NT2, 02 §7.1)
    fingerprint_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    agent_pubkey: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # Ed25519
    hostname_enc: Mapped[str | None] = mapped_column(String(128))  # /enroll không gửi hostname
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime())
    status: Mapped[str] = mapped_column(String(10), nullable=False, default="active", server_default="active")

    __table_args__ = (
        CheckConstraint(_in("status", DEVICE_STATUSES), name="status"),
        CheckConstraint("length(fingerprint_hash) = 64", name="fingerprint_hash_len"),
        CheckConstraint("length(agent_pubkey) = 32", name="agent_pubkey_len"),
        # Một máy chỉ có 1 bản ghi ĐANG HOẠT ĐỘNG; bản đã thu hồi không chặn ghép đôi lại
        Index(
            "uq_device_fingerprint_active",
            "fingerprint_hash",
            unique=True,
            postgresql_where=text("status = 'active'"),
            sqlite_where=text("status = 'active'"),
        ),
    )


# ---------------------------------------------------------------------------
# ENROLL_CODE (bổ sung, ngoài ERD)
# ---------------------------------------------------------------------------
class EnrollCode(Base):
    """Mã ghép đôi 8 ký tự Crockford Base32: chỉ lưu băm, hạn 10 phút, dùng 1 lần."""

    __tablename__ = "enroll_code"

    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=_utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())  # có → 409

    __table_args__ = (
        CheckConstraint("length(code_hash) = 64", name="code_hash_len"),
        CheckConstraint("expires_at > created_at", name="expires_after_created"),
    )


# ---------------------------------------------------------------------------
# POLICY
# ---------------------------------------------------------------------------
class Policy(Base):
    """Mỗi lần phụ huynh sửa luật = 1 dòng mới với version + 1 (không UPDATE dòng cũ)."""

    __tablename__ = "policy"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    body: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False)
    signature: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # Ed25519(JCS(body))
    kid: Mapped[str] = mapped_column(String(32), nullable=False)  # bổ sung: "srv-2026-10"
    issued_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)  # parent/admin id

    __table_args__ = (
        # Chống trùng version; đồng thời là chỉ mục cho "lấy policy mới nhất của trẻ"
        UniqueConstraint("child_id", "version"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("length(signature) = 64", name="signature_len"),
        CheckConstraint("expires_at > issued_at", name="expires_after_issued"),
    )


# ---------------------------------------------------------------------------
# USAGE_EVENT
# ---------------------------------------------------------------------------
class UsageEvent(Base):
    """Đúng 7 trường theo F3 + eid (khóa idempotency, UUIDv7 do agent sinh).

    child_id phải lấy từ device của access token, KHÔNG tin giá trị agent gửi lên.
    """

    __tablename__ = "usage_event"

    eid: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)  # không default: agent sinh
    ts: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), nullable=False)
    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False)
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)  # tên app hoặc eTLD+1
    duration_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    policy_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)

    __table_args__ = (
        CheckConstraint(_in("type", EVENT_TYPES), name="type"),
        CheckConstraint("duration_sec BETWEEN 0 AND 86400", name="duration_range"),
        CheckConstraint("length(subject) <= 255", name="subject_len"),
        Index("ix_usage_event_child_id_ts", "child_id", "ts"),  # dashboard
        Index("ix_usage_event_ts", "ts"),  # job xóa sau 90 ngày
        Index("ix_usage_event_device_id", "device_id"),  # CASCADE khi xóa thiết bị
    )


# ---------------------------------------------------------------------------
# CHILD_REQUEST
# ---------------------------------------------------------------------------
class ChildRequest(Base):
    """Nút 'Xin thêm giờ' và 'Con nghĩ trang này bị chặn nhầm' (NT3).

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
    subject: Mapped[str | None] = mapped_column(String(255))  # app/miền bị chặn nhầm
    minutes: Mapped[int | None] = mapped_column(Integer)  # số phút xin thêm
    reason: Mapped[str | None] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(10), nullable=False, default="pending", server_default="pending")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=_utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    __table_args__ = (
        CheckConstraint(_in("reason", REQUEST_REASONS), name="reason"),
        CheckConstraint(_in("kind", REQUEST_KINDS), name="kind"),
        CheckConstraint(_in("status", REQUEST_STATUSES), name="status"),
        # Xin giờ thì phải có số phút hợp lý; báo chặn nhầm thì phải nói rõ cái gì.
        # Cần "minutes IS NOT NULL": nếu thiếu, NULL BETWEEN … ra NULL và CHECK cho qua.
        CheckConstraint(
            "kind <> 'more_time' OR (minutes IS NOT NULL AND minutes BETWEEN 1 AND 240)",
            name="more_time_minutes",
        ),
        CheckConstraint("kind <> 'wrong_block' OR subject IS NOT NULL", name="wrong_block_subject"),
        CheckConstraint("kind = 'more_time' OR reason IS NULL", name="reason_only_more_time"),
        # Đang chờ ⇔ chưa có thời điểm quyết định
        CheckConstraint(
            "(status = 'pending' AND decided_at IS NULL) OR (status <> 'pending' AND decided_at IS NOT NULL)",
            name="decided_consistent",
        ),
        CheckConstraint("decided_at IS NULL OR decided_at >= created_at", name="decided_after_created"),
        Index("ix_child_request_child_id_status", "child_id", "status"),
        Index("ix_child_request_created_at", "created_at"),
    )


# ---------------------------------------------------------------------------
# COMMAND
# ---------------------------------------------------------------------------
class Command(Base):
    """Lệnh khẩn. Khi gửi: issued_at = created_at, not_after = created_at + 5 phút, rồi ký."""

    __tablename__ = "command"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("device.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    args: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=_utcnow)
    acked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    status: Mapped[str] = mapped_column(String(10), nullable=False, default="pending", server_default="pending")

    __table_args__ = (
        CheckConstraint(_in("kind", COMMAND_KINDS), name="kind"),
        CheckConstraint(_in("status", COMMAND_STATUSES), name="status"),
        CheckConstraint(
            "(status = 'acked' AND acked_at IS NOT NULL) OR (status <> 'acked' AND acked_at IS NULL)",
            name="acked_consistent",
        ),
        Index("ix_command_device_id_status", "device_id", "status"),  # lệnh chờ ở heartbeat
    )


# ---------------------------------------------------------------------------
# AUDIT_LOG
# ---------------------------------------------------------------------------
class AuditLog(Base):
    """Nhật ký kiểm toán: append-only, có hash chain.

    hash = SHA256(prev_hash || JCS(nội dung dòng)); dòng đầu tiên có prev_hash = 32 byte 0.
    - Không FK CASCADE: xóa phụ huynh/trẻ KHÔNG được xóa nhật ký.
    - Không bao giờ UPDATE/DELETE bảng này.
    - old_value/new_value không chứa dữ liệu sử dụng, mật khẩu, email, secret.
    """

    __tablename__ = "audit_log"

    # BIGINT trên PostgreSQL; SQLite chỉ tự tăng với đúng "INTEGER PRIMARY KEY"
    seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    # Gán trong Python (không server_default) vì ts nằm trong dữ liệu được băm
    ts: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)  # không FK; None khi role=system
    actor_role: Mapped[str] = mapped_column(String(16), nullable=False)
    ip: Mapped[str | None] = mapped_column(String(45))  # IPv6 dài nhất 45 ký tự
    action: Mapped[str] = mapped_column(String(64), nullable=False)  # "policy_updated"
    target: Mapped[str] = mapped_column(String(64), nullable=False)  # "child:<uuid>"
    old_value: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    new_value: Mapped[dict[str, Any] | None] = mapped_column(JsonType)
    prev_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)

    __table_args__ = (
        CheckConstraint(_in("actor_role", AUDIT_ACTOR_ROLES), name="actor_role"),
        CheckConstraint("actor_role = 'system' OR actor_id IS NOT NULL", name="actor_required"),
        CheckConstraint("length(prev_hash) = 32", name="prev_hash_len"),
        CheckConstraint("length(hash) = 32", name="hash_len"),
        # Mỗi dòng chỉ có đúng 1 dòng nối tiếp → chuỗi không thể rẽ nhánh khi ghi đồng thời
        Index("uq_audit_log_prev_hash", "prev_hash", unique=True),
        Index("ix_audit_log_actor_id_ts", "actor_id", "ts"),
        Index("ix_audit_log_target_ts", "target", "ts"),  # trẻ xem "Bố mẹ đã thay đổi gì"
    )


# ---------------------------------------------------------------------------
# SESSION (đặt tên lớp ParentSession để không trùng sqlalchemy.orm.Session)
# ---------------------------------------------------------------------------
class ParentSession(Base):
    """Phiên đăng nhập dashboard: cookie chỉ chứa id gốc, DB chỉ lưu SHA-256 của id. Hạn 12 h."""

    __tablename__ = "session"

    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    parent_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("parent.id", ondelete="CASCADE"), nullable=False, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        index=True,  # dọn phiên hết hạn
    )
    csrf_secret: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (CheckConstraint("length(id_hash) = 64", name="id_hash_len"),)


# ---------------------------------------------------------------------------
# REFRESH_TOKEN
# ---------------------------------------------------------------------------
class RefreshToken(Base):
    """Refresh token 30 ngày, xoay vòng. Token cũ bị gửi lại → thu hồi cả family_id."""

    __tablename__ = "refresh_token"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)  # SHA256(token)
    device_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("device.id", ondelete="CASCADE"), nullable=False, index=True
    )
    family_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())

    __table_args__ = (CheckConstraint("length(token_hash) = 64", name="token_hash_len"),)


# ---------------------------------------------------------------------------
# DAILY_ROLLUP
# ---------------------------------------------------------------------------
class DailyRollup(Base):
    """Tổng hợp mỗi 5 phút để dashboard đọc nhanh. ERD không có PK → dùng khóa chính ghép."""

    __tablename__ = "daily_rollup"

    child_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("child.id", ondelete="CASCADE"), nullable=False)
    day: Mapped[date] = mapped_column(Date, nullable=False)
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    total_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))

    __table_args__ = (
        # Khóa ghép: vừa chống trùng (để upsert), vừa là chỉ mục (child_id, day, …)
        PrimaryKeyConstraint("child_id", "day", "type", "subject"),
        CheckConstraint(_in("type", EVENT_TYPES), name="type"),
        CheckConstraint("total_sec >= 0", name="total_sec_nonneg"),
        CheckConstraint("count >= 0", name="count_nonneg"),
        Index("ix_daily_rollup_day", "day"),  # job xóa sau 90 ngày
    )


# ---------------------------------------------------------------------------
# SQLite: bật khóa ngoại cho mỗi kết nối (không có thì CASCADE không chạy)
# ---------------------------------------------------------------------------
def enable_sqlite_foreign_keys(engine: Engine) -> None:
    """Gọi 1 lần sau khi tạo engine. Với async engine: truyền ``async_engine.sync_engine``."""

    if engine.dialect.name != "sqlite":
        return

    @event.listens_for(engine, "connect")
    def _set_pragma(dbapi_conn: Any, _record: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.close()
