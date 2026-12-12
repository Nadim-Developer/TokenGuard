"""Add virtual_keys, prompt_templates, trace_scores, datasets, and dataset_items tables.

Revision ID: 20261210_000004_competitor_features
Revises: 20261208_000003_mcp_servers
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "20261210_000004_competitor_features"
down_revision = "20261208_000003_mcp_servers"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "virtual_keys",
        sa.Column("id", sa.String(36), primary_key=True, nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("key_prefix", sa.String(24), nullable=False),
        sa.Column("key_hash", sa.String(64), unique=True, nullable=False),
        sa.Column("tenant_id", sa.String(64), nullable=False),
        sa.Column("allowed_models", sa.JSON(), nullable=False),
        sa.Column("max_budget_usd", sa.Numeric(10, 6), nullable=True),
        sa.Column("spend_usd", sa.Numeric(10, 6), nullable=False),
        sa.Column("budget_fallback_model", sa.String(120), nullable=True),
        sa.Column("rpm_limit", sa.Integer(), nullable=True),
        sa.Column("tpm_limit", sa.Integer(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_virtual_keys_name", "virtual_keys", ["name"])
    op.create_index("ix_virtual_keys_key_hash", "virtual_keys", ["key_hash"])
    op.create_index("ix_virtual_keys_tenant_id", "virtual_keys", ["tenant_id"])

    op.create_table(
        "prompt_templates",
        sa.Column("id", sa.String(36), primary_key=True, nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("label", sa.String(50), nullable=True),
        sa.Column("system_text", sa.Text(), nullable=True),
        sa.Column("template_text", sa.Text(), nullable=False),
        sa.Column("variables", sa.JSON(), nullable=False),
        sa.Column("commit_message", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("name", "version", name="uq_prompt_name_version"),
    )
    op.create_index("ix_prompt_templates_name", "prompt_templates", ["name"])
    op.create_index("ix_prompt_templates_label", "prompt_templates", ["label"])

    op.create_table(
        "trace_scores",
        sa.Column("id", sa.String(36), primary_key=True, nullable=False),
        sa.Column("trace_id", sa.String(36), sa.ForeignKey("traces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("value", sa.Numeric(8, 4), nullable=False),
        sa.Column("label", sa.String(50), nullable=True),
        sa.Column("comment", sa.Text(), nullable=True),
        sa.Column("source", sa.String(30), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_trace_scores_trace_id", "trace_scores", ["trace_id"])
    op.create_index("ix_trace_scores_name", "trace_scores", ["name"])

    op.create_table(
        "datasets",
        sa.Column("id", sa.String(36), primary_key=True, nullable=False),
        sa.Column("name", sa.String(120), unique=True, nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_datasets_name", "datasets", ["name"])

    op.create_table(
        "dataset_items",
        sa.Column("id", sa.String(36), primary_key=True, nullable=False),
        sa.Column("dataset_id", sa.String(36), sa.ForeignKey("datasets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_trace_id", sa.String(36), nullable=True),
        sa.Column("input_messages", sa.JSON(), nullable=False),
        sa.Column("expected_output", sa.Text(), nullable=True),
        sa.Column("assertions", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_dataset_items_dataset_id", "dataset_items", ["dataset_id"])


def downgrade() -> None:
    op.drop_table("dataset_items")
    op.drop_table("datasets")
    op.drop_table("trace_scores")
    op.drop_table("prompt_templates")
    op.drop_table("virtual_keys")
