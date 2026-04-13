"""Initial schema.

Revision ID: 0001
Revises:
Create Date: 2026-04-08
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "assets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("type", sa.String(50), nullable=False),
        sa.Column("value", sa.Text, nullable=False, unique=True),
        sa.Column("tags", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        "scan_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("mode", sa.String(10), nullable=False, server_default="full"),
        sa.Column("config", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("started_at", sa.TIMESTAMP(timezone=True)),
        sa.Column("finished_at", sa.TIMESTAMP(timezone=True)),
        sa.Column("created_at", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        "scan_targets",
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_runs.id"), primary_key=True),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id"), primary_key=True),
        sa.Column("origin", sa.String(20), nullable=False, server_default="seed"),
    )

    op.create_table(
        "tool_executions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_runs.id"), nullable=False),
        sa.Column("tool_name", sa.String(100), nullable=False),
        sa.Column("stage", sa.String(50), nullable=False),
        sa.Column("tier", sa.Integer, nullable=False, server_default="1"),
        sa.Column("chunk_index", sa.Integer, nullable=False, server_default="0"),
        sa.Column("chunk_total", sa.Integer, nullable=False, server_default="1"),
        sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("raw_output", postgresql.JSONB),
        sa.Column("error_msg", sa.Text),
        sa.Column("started_at", sa.TIMESTAMP(timezone=True)),
        sa.Column("finished_at", sa.TIMESTAMP(timezone=True)),
    )
    op.create_index("idx_tool_executions_scan_run", "tool_executions", ["scan_run_id"])
    op.create_index("idx_tool_executions_tool_stage", "tool_executions", ["tool_name", "stage"])

    op.create_table(
        "findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id"), nullable=False),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_runs.id"), nullable=False),
        sa.Column("tool_name", sa.String(100), nullable=False),
        sa.Column("finding_type", sa.String(100), nullable=False),
        sa.Column("severity", sa.String(20)),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("detail", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("ocsf", postgresql.JSONB),
        sa.Column("fingerprint", sa.Text, nullable=False),
        sa.Column("source_count", sa.Integer, nullable=False, server_default="1"),
        sa.Column("confidence", sa.String(10), nullable=False, server_default="low"),
        sa.Column("sources", postgresql.JSONB, nullable=False, server_default="[]"),
        sa.Column("first_seen", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_seen", sa.TIMESTAMP(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("asset_id", "fingerprint", name="uq_findings_asset_fingerprint"),
    )
    op.create_index("idx_findings_scan_run", "findings", ["scan_run_id"])
    op.create_index("idx_findings_asset", "findings", ["asset_id"])
    op.create_index("idx_findings_ocsf", "findings", ["ocsf"], postgresql_using="gin")

    op.create_table(
        "tool_registry",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("stage", sa.String(50), nullable=False),
        sa.Column("version", sa.Text),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default="true"),
        sa.Column("config", postgresql.JSONB, nullable=False, server_default="{}"),
    )


def downgrade() -> None:
    op.drop_table("tool_registry")
    op.drop_index("idx_findings_ocsf", table_name="findings")
    op.drop_index("idx_findings_asset", table_name="findings")
    op.drop_index("idx_findings_scan_run", table_name="findings")
    op.drop_table("findings")
    op.drop_index("idx_tool_executions_tool_stage", table_name="tool_executions")
    op.drop_index("idx_tool_executions_scan_run", table_name="tool_executions")
    op.drop_table("tool_executions")
    op.drop_table("scan_targets")
    op.drop_table("scan_runs")
    op.drop_table("assets")
