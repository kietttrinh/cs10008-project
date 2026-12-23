"""Child request decisions: who or what ended a request, the command that carries it (NT3, T-048).

``child_request`` gains ``decision_code`` (``by_parent`` / ``expired``, NULL while pending), ``cmd_id``
(the decision's command) and ``notice_cmd_id`` (the one ``not_delivered`` follow-up), plus a partial
unique index: one pending ``more_time`` per child. ``command.kind`` also allows ``request_decided``.
Existing decided rows (none: no route decided anything before T-048) get ``by_parent``.

Revision ID: 7d3e5b19c0a4
Revises: 7e3a91c4d5b2
Create Date: 2026-12-22 21:10:00

Owner: SV-Server · Task: T-048
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "7d3e5b19c0a4"  # pragma: allowlist secret (Alembic revision id, not a secret)
down_revision: str | Sequence[str] | None = "7e3a91c4d5b2"  # pragma: allowlist secret (Alembic revision id)
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_KINDS_BEFORE = "kind IN ('lock', 'unlock', 'add_minutes', 'purge', 'refresh_policy')"
_KINDS_AFTER = "kind IN ('lock', 'unlock', 'add_minutes', 'purge', 'refresh_policy', 'request_decided')"
_ONE_PENDING = "kind = 'more_time' AND status = 'pending'"
_DECISION = (
    "(status = 'pending' AND decision_code IS NULL)"
    " OR (status <> 'pending' AND decision_code IS NOT NULL AND decision_code IN ('by_parent', 'expired'))"
)


def upgrade() -> None:
    with op.batch_alter_table("command", schema=None) as batch_op:
        batch_op.drop_constraint(batch_op.f("ck_command_kind"), type_="check")
        batch_op.create_check_constraint(batch_op.f("ck_command_kind"), _KINDS_AFTER)
    with op.batch_alter_table("child_request", schema=None) as batch_op:
        batch_op.add_column(sa.Column("decision_code", sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column("cmd_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("notice_cmd_id", sa.Uuid(), nullable=True))
    op.execute("UPDATE child_request SET decision_code = 'by_parent' WHERE status <> 'pending'")
    with op.batch_alter_table("child_request", schema=None) as batch_op:
        batch_op.create_foreign_key(
            batch_op.f("fk_child_request_cmd_id_command"), "command", ["cmd_id"], ["id"], ondelete="SET NULL"
        )
        batch_op.create_foreign_key(
            batch_op.f("fk_child_request_notice_cmd_id_command"),
            "command",
            ["notice_cmd_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_check_constraint(batch_op.f("ck_child_request_decision_code_consistent"), _DECISION)
        batch_op.create_index(
            "ux_child_request_one_pending_more_time",
            ["child_id"],
            unique=True,
            postgresql_where=sa.text(_ONE_PENDING),
            sqlite_where=sa.text(_ONE_PENDING),
        )


def downgrade() -> None:
    stored = op.get_bind().execute(sa.text("SELECT count(*) FROM command WHERE kind = 'request_decided'")).scalar()
    if stored:  # the old CHECK would refuse these rows; dropping them would lose a decision on its way
        raise RuntimeError(f"{stored} request_decided command row(s) exist; delete them before downgrading")
    with op.batch_alter_table("child_request", schema=None) as batch_op:
        batch_op.drop_index("ux_child_request_one_pending_more_time")
        batch_op.drop_constraint(batch_op.f("ck_child_request_decision_code_consistent"), type_="check")
        batch_op.drop_constraint("fk_child_request_notice_cmd_id_command", type_="foreignkey")
        batch_op.drop_constraint("fk_child_request_cmd_id_command", type_="foreignkey")
        batch_op.drop_column("notice_cmd_id")
        batch_op.drop_column("cmd_id")
        batch_op.drop_column("decision_code")
    with op.batch_alter_table("command", schema=None) as batch_op:
        batch_op.drop_constraint(batch_op.f("ck_command_kind"), type_="check")
        batch_op.create_check_constraint(batch_op.f("ck_command_kind"), _KINDS_BEFORE)
