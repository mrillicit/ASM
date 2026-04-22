"""Add metadata JSONB column to assets; document cloud_asset type support.

Revision ID: 20260421_0001
Revises: 20260416_0001
Create Date: 2026-04-21

Notes:
    - asset.type is VARCHAR(50); no DDL change is required to accept
      'cloud_asset' — the column already accepts any string value.
    - The metadata column uses the DB name 'metadata'; the SQLAlchemy
      model attribute is 'asset_metadata' to avoid shadowing
      DeclarativeBase.metadata.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260421_0001"
down_revision = "20260416_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "assets",
        sa.Column("metadata", postgresql.JSONB, nullable=True),
    )


def downgrade() -> None:
    op.drop_column("assets", "metadata")
