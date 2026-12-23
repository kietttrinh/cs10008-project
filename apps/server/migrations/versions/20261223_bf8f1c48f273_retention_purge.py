"""Retention and "delete my child's data": ``history_purge``, ``parent.deletion_requested_at``, audit trigger (T-046).

1. ``parent.deletion_requested_at`` (nullable) with a partial index on the marked accounts: phase 1 of
   account deletion sets it, phase 2 (the retention job) deletes the account once no device is active.
2. ``history_purge``: one row per (device, child) whose PC must still clear that child's queued data;
   uploads of that child from that PC are refused while the row exists.
3. ``child.history_clearing_since`` (nullable): set while the server still deletes a cleared child's
   events in batches (net review I1); the child's uploads are refused meanwhile.
4. The audit ``DELETE`` trigger is relaxed to rows younger than 364 days by the database clock (spec
   T-046 D3): the retention job deletes at 365 days and leaves a chained ``audit.retention_pruned`` row.
   ``UPDATE`` and (PostgreSQL) ``TRUNCATE`` stay refused for every row.

The trigger statements are copied from ``ogk_server.infra.models`` on purpose (revisions stay free of
app imports); ``test_migrations.py`` compares this path with ``create_all``. The downgrade restores the
strict trigger and drops the table and the columns.

Revision ID: bf8f1c48f273
Revises: 7e3a91c4d5b2
Create Date: 2026-12-23 12:00:00

Owner: SV-Server · Task: T-046
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "bf8f1c48f273"  # pragma: allowlist secret (Alembic revision id, not a secret)
down_revision: str | Sequence[str] | None = "7e3a91c4d5b2"  # pragma: allowlist secret (Alembic revision id)
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UTC = sa.DateTime(timezone=True)
_RAISE_SQLITE = "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END"
_STRICT = {
    "sqlite": f"CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log {_RAISE_SQLITE}",
    "postgresql": "CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
    "FOR EACH ROW EXECUTE FUNCTION audit_log_refuse_change()",
}
_RELAXED = {
    "sqlite": "CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
    f"WHEN OLD.ts >= datetime('now', '-364 days') {_RAISE_SQLITE}",
    "postgresql": "CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
    "FOR EACH ROW WHEN (OLD.ts >= now() - interval '364 days') EXECUTE FUNCTION audit_log_refuse_change()",
}


def upgrade() -> None:
    with op.batch_alter_table("parent", schema=None) as batch_op:
        batch_op.add_column(sa.Column("deletion_requested_at", _UTC, nullable=True))
    op.create_index(
        "ix_parent_deletion_requested_at",
        "parent",
        ["deletion_requested_at"],
        unique=False,
        postgresql_where=sa.text("deletion_requested_at IS NOT NULL"),
        sqlite_where=sa.text("deletion_requested_at IS NOT NULL"),
    )
    with op.batch_alter_table("child", schema=None) as batch_op:
        batch_op.add_column(sa.Column("history_clearing_since", _UTC, nullable=True))
    op.create_table(
        "history_purge",
        sa.Column("device_id", sa.Uuid(), nullable=False),
        sa.Column("child_id", sa.Uuid(), nullable=False),
        sa.Column("requested_at", _UTC, nullable=False),
        sa.Column("last_cmd_id", sa.Uuid(), nullable=True),
        sa.Column("last_issued_at", _UTC, nullable=True),
        sa.Column("rejected_at", _UTC, nullable=True),
        sa.CheckConstraint(
            "(last_cmd_id IS NULL) = (last_issued_at IS NULL)", name=op.f("ck_history_purge_last_cmd_consistent")
        ),
        sa.ForeignKeyConstraint(
            ["child_id"], ["child.id"], name=op.f("fk_history_purge_child_id_child"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["device.id"], name=op.f("fk_history_purge_device_id_device"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("device_id", "child_id", name=op.f("pk_history_purge")),
    )
    _replace_delete_trigger(_RELAXED)


def downgrade() -> None:
    _replace_delete_trigger(_STRICT)
    op.drop_table("history_purge")
    with op.batch_alter_table("child", schema=None) as batch_op:
        batch_op.drop_column("history_clearing_since")
    op.drop_index("ix_parent_deletion_requested_at", table_name="parent")
    with op.batch_alter_table("parent", schema=None) as batch_op:
        batch_op.drop_column("deletion_requested_at")


def _replace_delete_trigger(statements: dict[str, str]) -> None:
    dialect = op.get_bind().dialect.name
    op.execute("DROP TRIGGER audit_log_no_delete" + (" ON audit_log" if dialect == "postgresql" else ""))
    op.execute(statements[dialect])
