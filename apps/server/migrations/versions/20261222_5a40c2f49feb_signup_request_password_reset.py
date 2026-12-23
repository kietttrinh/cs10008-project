"""Signup and password-reset links sent by mail (F5, T-085 §3.13, §3.18).

Two new tables, nothing else changes. ``signup_request`` has no FK (the parent does not exist yet);
``password_reset`` is deleted with its parent. Only ``SHA-256(token)`` is stored.

Revision ID: 5a40c2f49feb
Revises: 7d3e5b19c0a4
Create Date: 2026-12-22 15:30:00

Owner: SV-Server · Task: T-085
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "5a40c2f49feb"  # pragma: allowlist secret (Alembic revision id, not a secret)
down_revision: str | Sequence[str] | None = "7d3e5b19c0a4"  # pragma: allowlist secret
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UTC = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "signup_request",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("email_hash", sa.String(length=64), nullable=False),
        sa.Column("email_enc", sa.String(length=400), nullable=True),
        sa.Column("locale", sa.String(length=2), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", _UTC, nullable=False),
        sa.Column("expires_at", _UTC, nullable=False),
        sa.Column("used_at", _UTC, nullable=True),
        sa.CheckConstraint("length(email_hash) = 64", name=op.f("ck_signup_request_email_hash_len")),
        sa.CheckConstraint("length(token_hash) = 64", name=op.f("ck_signup_request_token_hash_len")),
        sa.CheckConstraint("locale IN ('vi', 'en')", name=op.f("ck_signup_request_locale")),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_signup_request_expires_after_created")),
        sa.CheckConstraint(
            "used_at IS NULL OR used_at >= created_at", name=op.f("ck_signup_request_used_after_created")
        ),
        sa.CheckConstraint("used_at IS NULL OR email_enc IS NULL", name=op.f("ck_signup_request_used_clears_email")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_signup_request")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_signup_request_token_hash")),
    )
    with op.batch_alter_table("signup_request", schema=None) as batch_op:
        batch_op.create_index("ix_signup_request_created_at", ["created_at"], unique=False)
        batch_op.create_index("ix_signup_request_email_hash_created_at", ["email_hash", "created_at"], unique=False)

    op.create_table(
        "password_reset",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("parent_id", sa.Uuid(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", _UTC, nullable=False),
        sa.Column("expires_at", _UTC, nullable=False),
        sa.Column("used_at", _UTC, nullable=True),
        sa.CheckConstraint("length(token_hash) = 64", name=op.f("ck_password_reset_token_hash_len")),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_password_reset_expires_after_created")),
        sa.CheckConstraint(
            "used_at IS NULL OR used_at >= created_at", name=op.f("ck_password_reset_used_after_created")
        ),
        sa.ForeignKeyConstraint(
            ["parent_id"], ["parent.id"], name=op.f("fk_password_reset_parent_id_parent"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_password_reset")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_password_reset_token_hash")),
    )
    with op.batch_alter_table("password_reset", schema=None) as batch_op:
        batch_op.create_index("ix_password_reset_created_at", ["created_at"], unique=False)
        batch_op.create_index("ix_password_reset_parent_id_created_at", ["parent_id", "created_at"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("password_reset", schema=None) as batch_op:
        batch_op.drop_index("ix_password_reset_parent_id_created_at")
        batch_op.drop_index("ix_password_reset_created_at")
    op.drop_table("password_reset")
    with op.batch_alter_table("signup_request", schema=None) as batch_op:
        batch_op.drop_index("ix_signup_request_email_hash_created_at")
        batch_op.drop_index("ix_signup_request_created_at")
    op.drop_table("signup_request")
