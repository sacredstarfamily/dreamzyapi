"""Add password recovery and shared request rate limits."""
from alembic import op
import sqlalchemy as sa

revision = '91bd6a7f3e20'
down_revision = '8edbc7f13285'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('password_reset',
                    sa.Column('user_id', sa.Integer(), sa.ForeignKey('user.id', ondelete='CASCADE'), primary_key=True),
                    sa.Column('digest', sa.String(64), nullable=False, unique=True),
                    sa.Column('account_state', sa.String(64), nullable=False),
                    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False))
    op.create_table('password_reset_limit',
                    sa.Column('key', sa.String(64), primary_key=True),
                    sa.Column('count', sa.Integer(), nullable=False),
                    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False))
    op.create_index('ix_password_reset_limit_expires_at', 'password_reset_limit', ['expires_at'])
    if op.get_bind().dialect.name == 'postgresql':
        for table in ('password_reset', 'password_reset_limit'):
            op.execute(f'ALTER TABLE {table} ENABLE ROW LEVEL SECURITY')
            op.execute(f'REVOKE ALL ON TABLE {table} FROM PUBLIC')
            for role in ('anon', 'authenticated'):
                op.execute(f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN REVOKE ALL ON TABLE {table} FROM {role}; END IF; END $$")


def downgrade():
    op.drop_table('password_reset_limit')
    op.drop_table('password_reset')
