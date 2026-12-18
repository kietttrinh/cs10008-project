"""Device health snapshot of the last heartbeat: policy version, agent version, flags (F4.6).

Overwritten on every heartbeat, no history, no usage data (PRIVACY.md §2, spec T-012 §8 Q2).
All three columns are nullable: devices paired before T-012 have not sent one yet. Plain
ADD COLUMN on upgrade; the downgrade rebuilds the table (SQLite), which keeps the partial
unique index ``uq_device_fingerprint_active`` (checked by ``test_migrations.py``).

Revision ID: c1aee2860fb3
Revises: 793ccf94cc2f
Create Date: 2026-12-08 20:33:11

Owner: SV-Server · Task: T-012
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "c1aee2860fb3"  # pragma: allowlist secret (Alembic revision id, not a secret)
down_revision: str | Sequence[str] | None = "793ccf94cc2f"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("device", schema=None) as batch_op:
        batch_op.add_column(sa.Column("last_policy_version", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("agent_version", sa.String(length=32), nullable=True))
        batch_op.add_column(
            sa.Column(
                "last_flags",
                sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
                nullable=True,
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("device", schema=None) as batch_op:
        batch_op.drop_column("last_flags")
        batch_op.drop_column("agent_version")
        batch_op.drop_column("last_policy_version")
