"""Persist operation assessment policies imported from OpenAPI."""
from alembic import op
import sqlalchemy as sa

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("endpoints", sa.Column("assessment", sa.JSON(), nullable=True))


def downgrade():
    op.drop_column("endpoints", "assessment")
