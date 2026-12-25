"""Store measured AI processing time and native evidence/uncertainty metadata."""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("agent_proposals", sa.Column("assessment_metadata", sa.JSON(), nullable=True))


def downgrade():
    with op.batch_alter_table("agent_proposals") as batch:
        batch.drop_column("assessment_metadata")
