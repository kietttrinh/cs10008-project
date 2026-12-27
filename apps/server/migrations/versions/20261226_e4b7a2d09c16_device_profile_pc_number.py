"""``device_profile.pc_number``: which PC of the child this is, "An's PC 1" (F4.1, spec T-095 §3.2).

Existing bindings are numbered 1, 2, 3… per child in pairing order; the column then becomes required
and unique per child.

Revision ID: e4b7a2d09c16
Revises: c93e5d71a8b4
Create Date: 2026-12-26 21:00:00

Owner: SV-Server · Task: T-095
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "e4b7a2d09c16"  # pragma: allowlist secret (Alembic revision id, not a secret)
down_revision: str | Sequence[str] | None = "c93e5d71a8b4"  # pragma: allowlist secret
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NUMBER_BY_PAIRING_ORDER = """
UPDATE device_profile SET pc_number = (
    SELECT count(*) FROM device_profile AS earlier
    WHERE earlier.child_id = device_profile.child_id
      AND (earlier.created_at < device_profile.created_at
           OR (earlier.created_at = device_profile.created_at AND earlier.device_id <= device_profile.device_id))
)
"""


def upgrade() -> None:
    with op.batch_alter_table("device_profile", schema=None) as batch_op:
        batch_op.add_column(sa.Column("pc_number", sa.Integer(), nullable=True))
    op.execute(sa.text(_NUMBER_BY_PAIRING_ORDER))
    with op.batch_alter_table("device_profile", schema=None) as batch_op:
        batch_op.alter_column("pc_number", existing_type=sa.Integer(), nullable=False)
        batch_op.create_check_constraint(batch_op.f("ck_device_profile_pc_number"), "pc_number >= 1")
        batch_op.create_unique_constraint(batch_op.f("uq_device_profile_child_id_pc_number"), ["child_id", "pc_number"])


def downgrade() -> None:
    with op.batch_alter_table("device_profile", schema=None) as batch_op:
        batch_op.drop_constraint(batch_op.f("uq_device_profile_child_id_pc_number"), type_="unique")
        batch_op.drop_constraint(batch_op.f("ck_device_profile_pc_number"), type_="check")
        batch_op.drop_column("pc_number")
