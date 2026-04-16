"""Add organizations table and org_id to assets, scan_runs, findings.

Revision ID: 20260416_0001
Revises: 0001
Create Date: 2026-04-16
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260416_0001"
down_revision = "0001"
branch_labels = None
depends_on = None

_DEFAULT_ORG_ID = "00000000-0000-0000-0000-000000000001"


def upgrade() -> None:
    # 1. Create organizations table
    op.create_table(
        "organizations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False, unique=True),
        sa.Column(
            "created_at",
            sa.TIMESTAMP(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    # 2. Insert default org
    op.execute(
        f"INSERT INTO organizations (id, name, created_at) "
        f"VALUES ('{_DEFAULT_ORG_ID}', 'default', now())"
    )

    # 3. Add org_id to assets with temporary default for backfill
    op.add_column(
        "assets",
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id"),
            nullable=False,
            server_default=_DEFAULT_ORG_ID,
        ),
    )

    # 4. Add org_id to scan_runs with temporary default for backfill
    op.add_column(
        "scan_runs",
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id"),
            nullable=False,
            server_default=_DEFAULT_ORG_ID,
        ),
    )

    # 5. Add org_id to findings with temporary default for backfill
    op.add_column(
        "findings",
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id"),
            nullable=False,
            server_default=_DEFAULT_ORG_ID,
        ),
    )

    # 6. Drop old unique constraint on assets.value (created as unnamed unique
    #    in initial migration; PostgreSQL auto-names it assets_value_key)
    op.drop_constraint("assets_value_key", "assets", type_="unique")

    # 7. Add new composite unique constraint
    op.create_unique_constraint(
        "uq_asset_org_type_value", "assets", ["org_id", "type", "value"]
    )

    # 8. Remove server defaults from org_id columns now that backfill is done
    op.alter_column("assets", "org_id", server_default=None)
    op.alter_column("scan_runs", "org_id", server_default=None)
    op.alter_column("findings", "org_id", server_default=None)


def downgrade() -> None:
    # Reverse step 8 / 7 / 6
    op.drop_constraint("uq_asset_org_type_value", "assets", type_="unique")

    # Restore original unique constraint on assets.value
    op.create_unique_constraint("assets_value_key", "assets", ["value"])

    # Drop org_id columns
    op.drop_column("findings", "org_id")
    op.drop_column("scan_runs", "org_id")
    op.drop_column("assets", "org_id")

    # Drop organizations table
    op.drop_table("organizations")
