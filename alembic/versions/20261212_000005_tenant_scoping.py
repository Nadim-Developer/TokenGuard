"""Add indexed tenant_id columns to request_records, protection_events, and datasets.

Revision ID: 20261212_000005_tenant_scoping
Revises: 20261210_000004_competitor_features
Create Date: 2026-12-12
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "20261212_000005_tenant_scoping"
down_revision = "20261210_000004_competitor_features"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("request_records") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(64), server_default="default", nullable=False))
        batch_op.create_index("ix_request_records_tenant_id", ["tenant_id"])

    with op.batch_alter_table("protection_events") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(64), server_default="default", nullable=False))
        batch_op.create_index("ix_protection_events_tenant_id", ["tenant_id"])

    with op.batch_alter_table("datasets") as batch_op:
        batch_op.add_column(sa.Column("tenant_id", sa.String(64), server_default="default", nullable=False))
        batch_op.create_index("ix_datasets_tenant_id", ["tenant_id"])


def downgrade() -> None:
    with op.batch_alter_table("datasets") as batch_op:
        batch_op.drop_index("ix_datasets_tenant_id")
        batch_op.drop_column("tenant_id")

    with op.batch_alter_table("protection_events") as batch_op:
        batch_op.drop_index("ix_protection_events_tenant_id")
        batch_op.drop_column("tenant_id")

    with op.batch_alter_table("request_records") as batch_op:
        batch_op.drop_index("ix_request_records_tenant_id")
        batch_op.drop_column("tenant_id")
