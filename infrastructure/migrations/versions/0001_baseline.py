"""baseline: schema_info marker table

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "schema_info",
        sa.Column("key", sa.Text, primary_key=True),
        sa.Column("value", sa.Text, nullable=False),
    )
    op.execute("INSERT INTO schema_info (key, value) VALUES ('baseline', 'gojeta-v1.0')")


def downgrade() -> None:
    op.drop_table("schema_info")
