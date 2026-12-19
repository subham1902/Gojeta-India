"""secret store: encrypted secrets table (AES-256-GCM, G-ADR-023)

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

_ORG_CTX = "current_setting('app.org_id', true)"


def upgrade() -> None:
    op.create_table(
        "secrets",
        sa.Column("id", sa.Text, primary_key=True),
        sa.Column("organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=False),
        sa.Column("purpose", sa.Text, nullable=False),
        sa.Column("ciphertext", sa.LargeBinary, nullable=False),
        sa.Column("nonce", sa.LargeBinary, nullable=False),
        sa.Column("kek_version", sa.Integer, nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("secrets_organisation_id_idx", "secrets", ["organisation_id"])
    op.execute("ALTER TABLE secrets ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE secrets FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON secrets FOR ALL "
        f"USING (organisation_id = {_ORG_CTX}) WITH CHECK (organisation_id = {_ORG_CTX})"
    )
    # Ciphertext is never edited by the app (db-bootstrap default privileges grant UPDATE).
    op.execute("REVOKE UPDATE ON secrets FROM gojeta_app")
    # `rotate-kek` runs as gojeta_owner across tenants; the table is FORCE RLS, so the owner
    # needs explicit policies (one command each). gojeta_app never matches them.
    op.execute(
        "CREATE POLICY secrets_rotate_read ON secrets FOR SELECT TO gojeta_owner USING (true)"
    )
    op.execute(
        "CREATE POLICY secrets_rotate ON secrets FOR UPDATE TO gojeta_owner "
        "USING (true) WITH CHECK (true)"
    )


def downgrade() -> None:
    op.drop_table("secrets")  # drops its indexes and policies with it
