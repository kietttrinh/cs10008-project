"""Command delivery: child, expiry, sender's name, the agent's answer (F4.2, T-044).

``child_id`` and ``not_after`` are NOT NULL. Existing rows (none are created before T-044) are
backfilled: the child of the command's device, and ``created_at + 5 minutes``. Batch mode rebuilds
the table on SQLite; PostgreSQL gets plain ALTERs.

Revision ID: 4a1c0d9e7b52
Revises: 2bdfe649c67d
Create Date: 2026-12-19 14:02:11

Owner: SV-Server · Task: T-044
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "4a1c0d9e7b52"  # pragma: allowlist secret (Alembic revision id, not a secret)
down_revision: str | Sequence[str] | None = "2bdfe649c67d"  # pragma: allowlist secret
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UTC = sa.DateTime(timezone=True)


def upgrade() -> None:
    with op.batch_alter_table("command", schema=None) as batch_op:
        batch_op.add_column(sa.Column("child_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("actor_display_enc", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("not_after", _UTC, nullable=True))
        batch_op.add_column(sa.Column("result", sa.String(length=10), nullable=True))
        batch_op.add_column(sa.Column("code", sa.String(length=32), nullable=True))
    op.execute("UPDATE command SET child_id = (SELECT d.child_id FROM device d WHERE d.id = command.device_id)")
    # Plain SQL (also valid for `alembic upgrade --sql`): the five minutes of 03 §10.1.
    if op.get_context().dialect.name == "postgresql":
        op.execute("UPDATE command SET not_after = created_at + interval '5 minutes'")
    else:
        op.execute("UPDATE command SET not_after = datetime(created_at, '+5 minutes')")
    with op.batch_alter_table("command", schema=None) as batch_op:
        batch_op.alter_column("child_id", existing_type=sa.Uuid(), nullable=False)
        batch_op.alter_column("not_after", existing_type=_UTC, nullable=False)
        batch_op.create_foreign_key(
            batch_op.f("fk_command_child_id_child"), "child", ["child_id"], ["id"], ondelete="CASCADE"
        )
        batch_op.create_check_constraint(batch_op.f("ck_command_result"), "result IN ('done', 'rejected')")
        batch_op.create_check_constraint(
            batch_op.f("ck_command_result_needs_ack"), "result IS NULL OR status = 'acked'"
        )
        batch_op.drop_index("ix_command_device_id_status")
        batch_op.create_index("ix_command_device_id_status_not_after", ["device_id", "status", "not_after"])


def downgrade() -> None:
    with op.batch_alter_table("command", schema=None) as batch_op:
        batch_op.drop_index("ix_command_device_id_status_not_after")
        batch_op.create_index("ix_command_device_id_status", ["device_id", "status"])
        batch_op.drop_constraint(batch_op.f("ck_command_result_needs_ack"), type_="check")
        batch_op.drop_constraint(batch_op.f("ck_command_result"), type_="check")
        batch_op.drop_constraint("fk_command_child_id_child", type_="foreignkey")
        batch_op.drop_column("code")
        batch_op.drop_column("result")
        batch_op.drop_column("not_after")
        batch_op.drop_column("actor_display_enc")
        batch_op.drop_column("child_id")
