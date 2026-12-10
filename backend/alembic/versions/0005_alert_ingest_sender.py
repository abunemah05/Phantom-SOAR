"""Preserve authenticated webhook sender provenance on alerts."""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("alerts", sa.Column("ingest_sender", sa.String(length=100), nullable=True))


def downgrade():
    with op.batch_alter_table("alerts") as batch:
        batch.drop_column("ingest_sender")
