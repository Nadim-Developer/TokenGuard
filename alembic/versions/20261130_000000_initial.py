"""Initial migration - create all tables."""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects.sqlite import JSON

from alembic import op

# revision identifiers
revision = "20261130_000000_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Providers table
    op.create_table(
        "providers",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(100), unique=True, nullable=False, index=True),
        sa.Column("type", sa.String(20), nullable=False, default="custom"),
        sa.Column("base_url", sa.String(500), nullable=False),
        sa.Column("auth_ref", sa.String(100), nullable=True),
        sa.Column("enabled", sa.Boolean, default=True, nullable=False),
        sa.Column("status", sa.String(20), default="inactive", nullable=False),
        sa.Column("capabilities", JSON, default=dict, nullable=False),
        sa.Column("timeout_seconds", sa.Integer, default=60, nullable=False),
        sa.Column("max_retries", sa.Integer, default=2, nullable=False),
        sa.Column("priority", sa.Integer, default=0, nullable=False),
        sa.Column("config", JSON, default=dict, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            onupdate=sa.func.now(),
            nullable=False,
        ),
        sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text, nullable=True),
    )
    op.create_index("ix_providers_enabled_status", "providers", ["enabled", "status"])

    # Models table
    op.create_table(
        "models",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "provider_id", sa.String(36), sa.ForeignKey("providers.id", ondelete="CASCADE"), nullable=False, index=True
        ),
        sa.Column("model_name", sa.String(200), nullable=False),
        sa.Column("display_name", sa.String(200), nullable=True),
        sa.Column("capabilities", JSON, default=dict, nullable=False),
        sa.Column("context_limit", sa.Integer, default=4096, nullable=False),
        sa.Column("max_output_tokens", sa.Integer, nullable=True),
        sa.Column("supports_streaming", sa.Boolean, default=True, nullable=False),
        sa.Column("supports_tools", sa.Boolean, default=False, nullable=False),
        sa.Column("supports_vision", sa.Boolean, default=False, nullable=False),
        sa.Column("supports_json_mode", sa.Boolean, default=False, nullable=False),
        sa.Column("pricing", JSON, default=dict, nullable=False),
        sa.Column("enabled", sa.Boolean, default=True, nullable=False),
        sa.Column("deprecated", sa.Boolean, default=False, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            onupdate=sa.func.now(),
            nullable=False,
        ),
        sa.UniqueConstraint("provider_id", "model_name", name="uq_provider_model"),
    )
    op.create_index("ix_models_enabled_provider", "models", ["enabled", "provider_id"])

    # Routing Policies table
    op.create_table(
        "routing_policies",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(100), unique=True, nullable=False, index=True),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("conditions", JSON, default=dict, nullable=False),
        sa.Column("candidates", JSON, default=list, nullable=False),
        sa.Column("fallback_rules", JSON, default=dict, nullable=False),
        sa.Column("enabled", sa.Boolean, default=True, nullable=False),
        sa.Column("priority", sa.Integer, default=0, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            onupdate=sa.func.now(),
            nullable=False,
        ),
    )

    # Request Records table
    op.create_table(
        "request_records",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("correlation_id", sa.String(64), unique=True, nullable=False, index=True),
        sa.Column("session_tag", sa.String(100), nullable=True, index=True),
        sa.Column("agent_tag", sa.String(100), nullable=True, index=True),
        sa.Column("requested_model", sa.String(200), nullable=True),
        sa.Column("selected_model", sa.String(200), nullable=True),
        sa.Column(
            "selected_provider_id",
            sa.String(36),
            sa.ForeignKey("providers.id", ondelete="SET NULL"),
            nullable=True,
            index=True,
        ),
        sa.Column("request_path", sa.String(200), nullable=False),
        sa.Column("request_method", sa.String(10), nullable=False),
        sa.Column("status", sa.String(20), default="received", nullable=False, index=True),
        sa.Column("routing_decision", sa.String(20), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False, index=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("latency_ms", sa.Integer, nullable=True),
        sa.Column("upstream_latency_ms", sa.Integer, nullable=True),
        sa.Column("prompt_tokens", sa.Integer, nullable=True),
        sa.Column("completion_tokens", sa.Integer, nullable=True),
        sa.Column("total_tokens", sa.Integer, nullable=True),
        sa.Column("cached_tokens", sa.Integer, nullable=True),
        sa.Column("estimated_cost_usd", sa.Numeric(10, 6), nullable=True),
        sa.Column("pricing_version", sa.String(50), nullable=True),
        sa.Column("cache_status", sa.String(20), nullable=True),
        sa.Column("cache_key_hash", sa.String(64), nullable=True),
        sa.Column("optimization_applied", sa.Boolean, default=False, nullable=False),
        sa.Column("optimization_details", JSON, default=dict, nullable=False),
        sa.Column("protection_triggered", sa.Boolean, default=False, nullable=False),
        sa.Column("protection_action", sa.String(20), nullable=True),
        sa.Column("protection_details", JSON, default=dict, nullable=False),
        sa.Column("error_code", sa.String(50), nullable=True),
        sa.Column("error_message", sa.Text, nullable=True),
        sa.Column("request_metadata", JSON, default=dict, nullable=False),
        sa.Column("response_metadata", JSON, default=dict, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_request_records_started_status", "request_records", ["started_at", "status"])
    op.create_index("ix_request_records_session_model", "request_records", ["session_tag", "selected_model"])
    op.create_index("ix_request_records_provider_started", "request_records", ["selected_provider_id", "started_at"])

    # Usage Estimates table
    op.create_table(
        "usage_estimates",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "request_id",
            sa.String(36),
            sa.ForeignKey("request_records.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("input_tokens", sa.Integer, nullable=False),
        sa.Column("output_tokens", sa.Integer, nullable=False),
        sa.Column("input_price_per_million", sa.Numeric(10, 4), nullable=False),
        sa.Column("output_price_per_million", sa.Numeric(10, 4), nullable=False),
        sa.Column("estimated_cost_usd", sa.Numeric(10, 6), nullable=False),
        sa.Column("pricing_source", sa.String(100), nullable=False),
        sa.Column("pricing_date", sa.DateTime(timezone=True), nullable=False),
        sa.Column("estimate_quality", sa.String(20), default="estimated", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_usage_estimates_request", "usage_estimates", ["request_id"])

    # Protection Events table
    op.create_table(
        "protection_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "request_id",
            sa.String(36),
            sa.ForeignKey("request_records.id", ondelete="SET NULL"),
            nullable=True,
            index=True,
        ),
        sa.Column("session_tag", sa.String(100), nullable=True, index=True),
        sa.Column("agent_tag", sa.String(100), nullable=True, index=True),
        sa.Column("signal_type", sa.String(50), nullable=False),
        sa.Column("threshold_value", sa.Numeric(10, 2), nullable=False),
        sa.Column("actual_value", sa.Numeric(10, 2), nullable=False),
        sa.Column("action", sa.String(20), nullable=False),
        sa.Column("reason", sa.Text, nullable=False),
        sa.Column("details", JSON, default=dict, nullable=False),
        sa.Column("resolved", sa.Boolean, default=False, nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_by", sa.String(100), nullable=True),
        sa.Column("resolution_action", sa.String(50), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False, index=True),
    )
    op.create_index("ix_protection_events_session_created", "protection_events", ["session_tag", "created_at"])

    # Cache Entries table
    op.create_table(
        "cache_entries",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("key_hash", sa.String(64), unique=True, nullable=False, index=True),
        sa.Column("scope", sa.String(100), nullable=False, default="global", index=True),
        sa.Column(
            "model_id", sa.String(36), sa.ForeignKey("models.id", ondelete="SET NULL"), nullable=True, index=True
        ),
        sa.Column("policy_version", sa.String(50), nullable=True),
        sa.Column("request_method", sa.String(10), nullable=False),
        sa.Column("request_path", sa.String(200), nullable=False),
        sa.Column("request_body_hash", sa.String(64), nullable=False),
        sa.Column("relevant_params_hash", sa.String(64), nullable=False),
        sa.Column("response_status", sa.Integer, nullable=False),
        sa.Column("response_body_hash", sa.String(64), nullable=False),
        sa.Column("response_headers_hash", sa.String(64), nullable=True),
        sa.Column("hit_count", sa.Integer, default=0, nullable=False),
        sa.Column("last_hit_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("token_count", sa.Integer, nullable=True),
        sa.Column("estimated_cost_saved_usd", sa.Numeric(10, 6), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True, index=True),
        sa.Column("invalidated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("invalidation_reason", sa.String(100), nullable=True),
    )
    op.create_index("ix_cache_entries_scope_expires", "cache_entries", ["scope", "expires_at"])
    op.create_index("ix_cache_entries_model_created", "cache_entries", ["model_id", "created_at"])

    # Settings table
    op.create_table(
        "settings",
        sa.Column("key", sa.String(100), primary_key=True),
        sa.Column("value", sa.Text, nullable=False),
        sa.Column("value_type", sa.String(20), default="string", nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("is_secret", sa.Boolean, default=False, nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            onupdate=sa.func.now(),
            nullable=False,
        ),
    )

    # Agent Sessions table
    op.create_table(
        "agent_sessions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("session_tag", sa.String(100), unique=True, nullable=False, index=True),
        sa.Column("source_adapter", sa.String(100), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("total_requests", sa.Integer, default=0, nullable=False),
        sa.Column("total_prompt_tokens", sa.Integer, default=0, nullable=False),
        sa.Column("total_completion_tokens", sa.Integer, default=0, nullable=False),
        sa.Column("total_estimated_cost_usd", sa.Numeric(10, 6), default=0, nullable=False),
        sa.Column("cache_hits", sa.Integer, default=0, nullable=False),
        sa.Column("protection_events", sa.Integer, default=0, nullable=False),
        sa.Column("active_policy", sa.String(100), nullable=True),
        sa.Column("budget_limit_usd", sa.Numeric(10, 6), nullable=True),
        sa.Column("budget_warned", sa.Boolean, default=False, nullable=False),
        sa.Column("budget_exceeded", sa.Boolean, default=False, nullable=False),
        sa.Column("metadata", JSON, default=dict, nullable=False),
    )


def downgrade() -> None:
    op.drop_table("agent_sessions")
    op.drop_table("settings")
    op.drop_table("cache_entries")
    op.drop_table("protection_events")
    op.drop_table("usage_estimates")
    op.drop_table("request_records")
    op.drop_table("routing_policies")
    op.drop_table("models")
    op.drop_table("providers")
