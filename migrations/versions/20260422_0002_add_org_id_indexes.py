"""Add org_id indexes to findings, scan_runs, assets."""
from alembic import op

revision = '20260422_0002'
down_revision = '20260422_0001'
branch_labels = None
depends_on = None

def upgrade():
    op.create_index('ix_findings_org_id', 'findings', ['org_id'])
    op.create_index('ix_scan_runs_org_id', 'scan_runs', ['org_id'])
    op.create_index('ix_assets_org_id', 'assets', ['org_id'])

def downgrade():
    op.drop_index('ix_findings_org_id', table_name='findings')
    op.drop_index('ix_scan_runs_org_id', table_name='scan_runs')
    op.drop_index('ix_assets_org_id', table_name='assets')
