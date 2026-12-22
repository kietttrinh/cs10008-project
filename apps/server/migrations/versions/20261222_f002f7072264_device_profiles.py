"""Device profiles: a PC belongs to a parent and serves several children (F4.1, T-084 §3.1, T-094).

Order of spec T-084 §3.1, tested on a database with rows:

1. add ``device.parent_id`` (nullable), create ``device_profile`` and ``device_removal``;
2. backfill ``device.parent_id`` from the device's child, one ``device_profile`` row per **active**
   device (a revoked device serves nobody), carrying the device's ``last_policy_version``;
3. make ``device.parent_id`` NOT NULL with its foreign key and index;
4. drop ``device.child_id`` and ``device.last_policy_version`` last.

``command.child_id`` was already added by T-044 (``4a1c0d9e7b52``). The downgrade refuses, and changes
nothing, unless every device has exactly one binding: a PC with several children, or a revoked PC
(no binding left), cannot get its single ``child_id`` back. It also refuses while a ``device_removal``
is open: dropping it would leave a child's data on a PC with nothing left to erase it. It is meant for
development only.

Revision ID: f002f7072264
Revises: 4a1c0d9e7b52
Create Date: 2026-12-22 15:10:00

Owner: SV-Server · Task: T-094
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "f002f7072264"  # pragma: allowlist secret (Alembic revision id, not a secret)
down_revision: str | Sequence[str] | None = "4a1c0d9e7b52"  # pragma: allowlist secret
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UTC = sa.DateTime(timezone=True)


def upgrade() -> None:
    with op.batch_alter_table("device", schema=None) as batch_op:
        batch_op.add_column(sa.Column("parent_id", sa.Uuid(), nullable=True))
    _create_device_profile()
    _create_device_removal()
    op.execute("UPDATE device SET parent_id = (SELECT c.parent_id FROM child c WHERE c.id = device.child_id)")
    # created_at: `device` has no creation time, so the binding starts at the migration.
    op.execute(
        "INSERT INTO device_profile (device_id, child_id, created_at, last_policy_version)"
        " SELECT id, child_id, CURRENT_TIMESTAMP, last_policy_version FROM device WHERE status = 'active'"
    )
    with op.batch_alter_table("device", schema=None) as batch_op:
        batch_op.alter_column("parent_id", existing_type=sa.Uuid(), nullable=False)
        batch_op.create_foreign_key(
            batch_op.f("fk_device_parent_id_parent"), "parent", ["parent_id"], ["id"], ondelete="CASCADE"
        )
        batch_op.create_index(batch_op.f("ix_device_parent_id"), ["parent_id"], unique=False)
        batch_op.drop_index(batch_op.f("ix_device_child_id"))
        batch_op.drop_constraint(batch_op.f("fk_device_child_id_child"), type_="foreignkey")
        batch_op.drop_column("child_id")
        batch_op.drop_column("last_policy_version")


def _create_device_profile() -> None:
    op.create_table(
        "device_profile",
        sa.Column("device_id", sa.Uuid(), nullable=False),
        sa.Column("child_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", _UTC, nullable=False),
        sa.Column("last_policy_version", sa.Integer(), nullable=True),
        sa.CheckConstraint(
            "last_policy_version IS NULL OR last_policy_version >= 0",
            name=op.f("ck_device_profile_last_policy_version"),
        ),
        sa.ForeignKeyConstraint(
            ["child_id"], ["child.id"], name=op.f("fk_device_profile_child_id_child"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["device.id"], name=op.f("fk_device_profile_device_id_device"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("device_id", "child_id", name=op.f("pk_device_profile")),
    )
    with op.batch_alter_table("device_profile", schema=None) as batch_op:
        batch_op.create_index("ix_device_profile_child_id", ["child_id"], unique=False)


def _create_device_removal() -> None:
    op.create_table(
        "device_removal",
        sa.Column("device_id", sa.Uuid(), nullable=False),
        sa.Column("child_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", _UTC, nullable=False),
        sa.Column("last_cmd_id", sa.Uuid(), nullable=True),
        sa.Column("last_issued_at", _UTC, nullable=True),
        sa.Column("rejected_at", _UTC, nullable=True),
        sa.Column("done_at", _UTC, nullable=True),
        sa.CheckConstraint(
            "(last_cmd_id IS NULL) = (last_issued_at IS NULL)", name=op.f("ck_device_removal_last_cmd_consistent")
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["device.id"], name=op.f("fk_device_removal_device_id_device"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("device_id", "child_id", name=op.f("pk_device_removal")),
    )


def downgrade() -> None:
    bad = op.get_bind().execute(
        sa.text(
            "SELECT count(*) FROM device d WHERE (SELECT count(*) FROM device_profile p WHERE p.device_id = d.id) <> 1"
        )
    )
    if bad.scalar_one():
        raise RuntimeError("downgrade refused: some devices do not have exactly one bound child (T-094)")
    open_removals = op.get_bind().execute(sa.text("SELECT count(*) FROM device_removal WHERE done_at IS NULL"))
    if open_removals.scalar_one():
        raise RuntimeError("downgrade refused: open device removals, a PC must still erase a child (T-094)")
    with op.batch_alter_table("device", schema=None) as batch_op:
        batch_op.add_column(sa.Column("child_id", sa.Uuid(), nullable=True))
        batch_op.add_column(sa.Column("last_policy_version", sa.Integer(), nullable=True))
    op.execute(
        "UPDATE device SET child_id = (SELECT p.child_id FROM device_profile p WHERE p.device_id = device.id),"
        " last_policy_version = (SELECT p.last_policy_version FROM device_profile p WHERE p.device_id = device.id)"
    )
    with op.batch_alter_table("device", schema=None) as batch_op:
        batch_op.alter_column("child_id", existing_type=sa.Uuid(), nullable=False)
        batch_op.create_foreign_key(
            batch_op.f("fk_device_child_id_child"), "child", ["child_id"], ["id"], ondelete="CASCADE"
        )
        batch_op.create_index(batch_op.f("ix_device_child_id"), ["child_id"], unique=False)
        batch_op.drop_index(batch_op.f("ix_device_parent_id"))
        batch_op.drop_constraint(batch_op.f("fk_device_parent_id_parent"), type_="foreignkey")
        batch_op.drop_column("parent_id")
    op.drop_table("device_removal")
    with op.batch_alter_table("device_profile", schema=None) as batch_op:
        batch_op.drop_index("ix_device_profile_child_id")
    op.drop_table("device_profile")
