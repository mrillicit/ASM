"""Add performance indexes: findings.severity, findings.status, assets.value."""
from alembic import op

revision = '20260422_0003'
down_revision = '20260422_0002'
branch_labels = None
depends_on = None


def upgrade():
    op.create_index('ix_findings_severity', 'findings', ['severity'])
    op.create_index('ix_findings_status', 'findings', ['status'])
    op.create_index('ix_assets_value', 'assets', ['value'])


def downgrade():
    op.drop_index('ix_findings_severity', table_name='findings')
    op.drop_index('ix_findings_status', table_name='findings')
    op.drop_index('ix_assets_value', table_name='assets')
