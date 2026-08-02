"""add approval decision check constraints

Revision ID: 493d0cd7eb30
Revises: c0455e981f07
Create Date: 2026-07-20 19:08:57.352648

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '493d0cd7eb30'
down_revision: Union[str, None] = 'c0455e981f07'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # SQLite requires table recreation ("batch mode") to add CHECK
    # constraints to an existing table — Alembic's batch_alter_table
    # handles this transparently (copies data into a new table with the
    # constraints, then swaps it in).
    with op.batch_alter_table("approvals") as batch_op:
        batch_op.create_check_constraint(
            "ck_approval_decided_requires_approved_by",
            "decision = 'pending' OR (approved_by IS NOT NULL AND length(approved_by) > 0)",
        )
        batch_op.create_check_constraint(
            "ck_approval_rejected_requires_justification",
            "decision != 'rejected' OR (justification IS NOT NULL AND length(justification) > 0)",
        )


def downgrade() -> None:
    with op.batch_alter_table("approvals") as batch_op:
        batch_op.drop_constraint("ck_approval_rejected_requires_justification", type_="check")
        batch_op.drop_constraint("ck_approval_decided_requires_approved_by", type_="check")
