"""connector isolation"""
import sqlalchemy as sa
from alembic import op

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('approval_votes', schema=None) as batch_op:
        batch_op.add_column(sa.Column('round', sa.Integer(), nullable=False, server_default="1"))
        batch_op.drop_constraint(batch_op.f('uq_approval_votes_user'), type_='unique')
        batch_op.create_unique_constraint('uq_approval_votes_user_round', ['approval_id', 'user_id', 'round'])

    with op.batch_alter_table('approvals', schema=None) as batch_op:
        batch_op.add_column(sa.Column('round', sa.Integer(), nullable=False, server_default="1"))

    with op.batch_alter_table('mcp_servers', schema=None) as batch_op:
        batch_op.add_column(sa.Column('config', sa.Text(), nullable=True))

    with op.batch_alter_table('mcp_tools', schema=None) as batch_op:
        batch_op.add_column(sa.Column('quarantine_reason', sa.String(length=300), nullable=True))



def downgrade() -> None:
    with op.batch_alter_table('mcp_tools', schema=None) as batch_op:
        batch_op.drop_column('quarantine_reason')

    with op.batch_alter_table('mcp_servers', schema=None) as batch_op:
        batch_op.drop_column('config')

    with op.batch_alter_table('approvals', schema=None) as batch_op:
        batch_op.drop_column('round')

    with op.batch_alter_table('approval_votes', schema=None) as batch_op:
        batch_op.drop_constraint('uq_approval_votes_user_round', type_='unique')
        batch_op.create_unique_constraint(batch_op.f('uq_approval_votes_user'), ['approval_id', 'user_id'])
        batch_op.drop_column('round')

