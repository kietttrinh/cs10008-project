"""Index refresh_token.expires_at: expired hashes are purged in batches (PRIVACY.md, 30 days).

Revision ID: 793ccf94cc2f
Revises: 1d0761795a15
Create Date: 2026-12-08 00:00:00

Owner: SV-Server · Task: T-011
"""

from collections.abc import Sequence

from alembic import op

revision: str = "793ccf94cc2f"
down_revision: str | Sequence[str] | None = "1d0761795a15"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("refresh_token", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_refresh_token_expires_at"), ["expires_at"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("refresh_token", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_refresh_token_expires_at"))
