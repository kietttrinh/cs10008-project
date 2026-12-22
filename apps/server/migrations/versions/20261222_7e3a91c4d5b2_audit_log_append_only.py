"""audit_log is append-only: triggers refuse UPDATE and DELETE (F4.4, spec T-047 D1).

SQLite: two ``BEFORE UPDATE`` / ``BEFORE DELETE`` triggers with ``RAISE(ABORT)``. PostgreSQL: one
``plpgsql`` function raising ``integrity_constraint_violation``, two row triggers and a ``TRUNCATE`` one
(row triggers do not fire on TRUNCATE). SQLite also needs ``PRAGMA recursive_triggers=ON`` (set on every
connection in ``models.enable_sqlite_foreign_keys``) so ``INSERT OR REPLACE`` fires the DELETE trigger. ``INSERT`` is
untouched. A trigger stops bugs and SQL injection, not someone who can drop it: the hash chain
(``verify-audit``) is the second line of defence.

The statements are copied from ``ogk_server.infra.models`` on purpose (revisions stay free of app
imports); ``test_migrations.py`` compares this path with ``create_all``. The T-046 retention job
will relax the DELETE trigger to rows older than 365 days. A later revision that rebuilds
``audit_log`` (``batch_alter_table``) must drop and recreate these triggers.

Revision ID: 7e3a91c4d5b2
Revises: 2bdfe649c67d
Create Date: 2026-12-22 12:00:00

Owner: SV-Server · Task: T-047
"""

from collections.abc import Sequence

from alembic import op

revision: str = "7e3a91c4d5b2"  # pragma: allowlist secret (Alembic revision id, not a secret)
down_revision: str | Sequence[str] | None = "2bdfe649c67d"  # pragma: allowlist secret (Alembic revision id)
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SQLITE = (
    "CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
    "CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
)
_POSTGRESQL = (
    "CREATE FUNCTION audit_log_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
    "RAISE EXCEPTION 'audit_log is append-only' USING ERRCODE = 'integrity_constraint_violation'; END $$",
    "CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log "
    "FOR EACH ROW EXECUTE FUNCTION audit_log_refuse_change()",
    "CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log "
    "FOR EACH ROW EXECUTE FUNCTION audit_log_refuse_change()",
    "CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log "
    "FOR EACH STATEMENT EXECUTE FUNCTION audit_log_refuse_change()",
)


def upgrade() -> None:
    for statement in _POSTGRESQL if _is_postgresql() else _SQLITE:
        op.execute(statement)
    # the audit page pages by seq inside one target: no temporary sort (spec T-047 §4)
    op.create_index("ix_audit_log_target_seq", "audit_log", ["target", "seq"])


def downgrade() -> None:
    op.drop_index("ix_audit_log_target_seq", table_name="audit_log")
    suffix = " ON audit_log" if _is_postgresql() else ""
    op.execute("DROP TRIGGER audit_log_no_update" + suffix)
    op.execute("DROP TRIGGER audit_log_no_delete" + suffix)
    if _is_postgresql():
        op.execute("DROP TRIGGER audit_log_no_truncate ON audit_log")
        op.execute("DROP FUNCTION audit_log_refuse_change()")


def _is_postgresql() -> bool:
    return op.get_bind().dialect.name == "postgresql"
