"""Add status lifecycle columns to findings.

Revision ID: 20260422_0001
Revises: 20260421_0001
Create Date: 2026-04-22
"""
from alembic import op
import sqlalchemy as sa

revision = '20260422_0001'
down_revision = '20260421_0001'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('findings', sa.Column('status', sa.String(20), nullable=False, server_default='open'))
    op.add_column('findings', sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True))


def downgrade():
    op.drop_column('findings', 'resolved_at')
    op.drop_column('findings', 'status')
