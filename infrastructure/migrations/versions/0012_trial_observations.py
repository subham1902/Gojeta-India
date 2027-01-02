"""trial observations (M10): procedure-specific, non-secret measurements per trial

Stores what a non-chat procedure observed (recall@k, a seeded document's id and whether its
removal was verified). The worker sends them in `TrialRecord.observations`; the ingestor stores
them as reported and never derives an outcome from them.

Revision ID: 0012
Revises: 0011
"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "trials",
        sa.Column("observations", sa.dialects.postgresql.JSONB(), nullable=False,
                  server_default=sa.text("'{}'::jsonb")),
    )  # fmt: skip
    op.execute(
        "ALTER TABLE trials ADD CONSTRAINT trials_observations_size"
        " CHECK (octet_length(observations::text) <= 16384)"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE trials DROP CONSTRAINT trials_observations_size")
    op.drop_column("trials", "observations")
