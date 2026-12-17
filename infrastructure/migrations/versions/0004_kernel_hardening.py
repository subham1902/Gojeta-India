"""kernel hardening: narrow gojeta_app on organisations/alembic_version, api_keys list index

Revision ID: 0004
Revises: 0003
"""

from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The tenant may rename itself and change its policy, but never rewrite `kind` (the DB guard
    # for admin:killswitch), delete itself, or touch immutable columns.
    op.execute("REVOKE UPDATE, DELETE ON organisations FROM gojeta_app")
    op.execute("GRANT UPDATE (name, policy, updated_at) ON organisations TO gojeta_app")
    op.execute("REVOKE ALL ON alembic_version FROM gojeta_app")
    op.execute(
        "CREATE INDEX api_keys_org_created_idx ON api_keys (organisation_id, created_at DESC, id DESC)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS api_keys_org_created_idx")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON alembic_version TO gojeta_app")
    op.execute("REVOKE UPDATE (name, policy, updated_at) ON organisations FROM gojeta_app")
    op.execute("GRANT UPDATE, DELETE ON organisations TO gojeta_app")
