"""Two-step verification of the parent account (F5, spec T-099 §3.1).

``parent`` gets the date TOTP was turned on, the last time step used and a failure counter with its
own lock; ``session`` gets ``mfa_pending``; ``recovery_code`` is new. ``parent.totp_secret_enc``
already exists, and ``NULL`` keeps meaning "off", so no row is rewritten.

Revision ID: c93e5d71a8b4
Revises: 5a40c2f49feb
Create Date: 2026-12-26 16:00:00

Owner: SV-Server · Task: T-099
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "c93e5d71a8b4"  # pragma: allowlist secret (Alembic revision id, not a secret)
down_revision: str | Sequence[str] | None = "5a40c2f49feb"  # pragma: allowlist secret
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UTC = sa.DateTime(timezone=True)


def upgrade() -> None:
    with op.batch_alter_table("parent", schema=None) as batch_op:
        batch_op.add_column(sa.Column("totp_enabled_at", _UTC, nullable=True))
        batch_op.add_column(sa.Column("totp_last_step", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("totp_failures", sa.Integer(), server_default=sa.text("0"), nullable=False))
        batch_op.add_column(sa.Column("totp_locked_until", _UTC, nullable=True))
    with op.batch_alter_table("session", schema=None) as batch_op:
        batch_op.add_column(sa.Column("mfa_pending", sa.Boolean(), server_default=sa.false(), nullable=False))
    op.create_table(
        "recovery_code",
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("parent_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint("length(code_hash) = 64", name=op.f("ck_recovery_code_code_hash_len")),
        sa.ForeignKeyConstraint(
            ["parent_id"], ["parent.id"], name=op.f("fk_recovery_code_parent_id_parent"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("code_hash", name=op.f("pk_recovery_code")),
    )
    with op.batch_alter_table("recovery_code", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_recovery_code_parent_id"), ["parent_id"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("recovery_code", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_recovery_code_parent_id"))
    op.drop_table("recovery_code")
    # A pending step would become a full session once the column is gone.
    op.execute(sa.text("DELETE FROM session WHERE mfa_pending"))
    with op.batch_alter_table("session", schema=None) as batch_op:
        batch_op.drop_column("mfa_pending")
    with op.batch_alter_table("parent", schema=None) as batch_op:
        batch_op.drop_column("totp_locked_until")
        batch_op.drop_column("totp_failures")
        batch_op.drop_column("totp_last_step")
        batch_op.drop_column("totp_enabled_at")
