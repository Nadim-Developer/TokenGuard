"""Add traces, trace_spans, and eval_runs tables.

Revision ID: 20261208_000001_traces_evals
Revises: 20261130_000000_initial
Create Date: 2026-12-08
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "20261208_000001_traces_evals"
down_revision = "20261130_000000_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "traces",
        sa.Column("id", sa.String(36), primary_key=True, nullable=False),
        sa.Column("correlation_id", sa.String(64), nullable=False),
        sa.Column("session_tag", sa.String(100), nullable=True),
        sa.Column("agent_tag", sa.String(100), nullable=True),
        sa.Column("tenant_id", sa.String(64), nullable=False),
        sa.Column("parent_trace_id", sa.String(36), nullable=True),
        sa.Column("replay_source_trace_id", sa.String(36), nullable=True),
        sa.Column("request_method", sa.String(10), nullable=False),
        sa.Column("request_path", sa.String(500), nullable=False),
        sa.Column("requested_model", sa.String(200), nullable=True),
        sa.Column("selected_model", sa.String(200), nullable=True),
        sa.Column("provider_name", sa.String(100), nullable=True),
        sa.Column("routing_decision", sa.String(50), nullable=True),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("prompt_tokens", sa.Integer(), nullable=True),
        sa.Column("completion_tokens", sa.Integer(), nullable=True),
        sa.Column("total_tokens", sa.Integer(), nullable=True),
        sa.Column("estimated_cost_usd", sa.Numeric(10, 6), nullable=False),
        sa.Column("capture_mode", sa.String(32), nullable=False),
        sa.Column("redacted_request", sa.JSON(), nullable=False),
        sa.Column("redacted_response", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_traces_correlation_id", "traces", ["correlation_id"])
    op.create_index("ix_traces_session_tag", "traces", ["session_tag"])
    op.create_index("ix_traces_agent_tag", "traces", ["agent_tag"])
    op.create_index("ix_traces_tenant_id", "traces", ["tenant_id"])
    op.create_index("ix_traces_parent_trace_id", "traces", ["parent_trace_id"])
    op.create_index("ix_traces_replay_source_trace_id", "traces", ["replay_source_trace_id"])
    op.create_index("ix_traces_requested_model", "traces", ["requested_model"])
    op.create_index("ix_traces_status", "traces", ["status"])
    op.create_index("ix_traces_created_at", "traces", ["created_at"])

    op.create_table(
        "trace_spans",
        sa.Column("id", sa.String(36), primary_key=True, nullable=False),
        sa.Column("trace_id", sa.String(36), sa.ForeignKey("traces.id", ondelete="CASCADE"), nullable=False),
        sa.Column("parent_span_id", sa.String(36), nullable=True),
        sa.Column("span_type", sa.String(32), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("attributes", sa.JSON(), nullable=False),
    )
    op.create_index("ix_trace_spans_trace_id", "trace_spans", ["trace_id"])
    op.create_index("ix_trace_spans_span_type", "trace_spans", ["span_type"])

    op.create_table(
        "eval_runs",
        sa.Column("id", sa.String(36), primary_key=True, nullable=False),
        sa.Column("suite_name", sa.String(120), nullable=False),
        sa.Column("manifest_path", sa.String(500), nullable=True),
        sa.Column("target_model", sa.String(120), nullable=False),
        sa.Column("total_cases", sa.Integer(), nullable=False),
        sa.Column("passed_cases", sa.Integer(), nullable=False),
        sa.Column("failed_cases", sa.Integer(), nullable=False),
        sa.Column("total_tokens", sa.Integer(), nullable=False),
        sa.Column("total_cost_usd", sa.Numeric(10, 6), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("results", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_eval_runs_suite_name", "eval_runs", ["suite_name"])
    op.create_index("ix_eval_runs_status", "eval_runs", ["status"])
    op.create_index("ix_eval_runs_created_at", "eval_runs", ["created_at"])


def downgrade() -> None:
    op.drop_table("eval_runs")
    op.drop_table("trace_spans")
    op.drop_table("traces")
