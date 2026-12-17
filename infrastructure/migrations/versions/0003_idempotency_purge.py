"""idempotency purge: let gojeta_owner delete expired idempotency keys across tenants

Revision ID: 0003
Revises: 0002
"""

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE POLICY purge_expired ON idempotency_keys FOR DELETE TO gojeta_owner "
        "USING (created_at < now() - interval '24 hours')"
    )
    # DELETE ... WHERE also needs SELECT visibility of the rows it filters on.
    op.execute(
        "CREATE POLICY purge_expired_read ON idempotency_keys FOR SELECT TO gojeta_owner "
        "USING (created_at < now() - interval '24 hours')"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS purge_expired_read ON idempotency_keys")
    op.execute("DROP POLICY IF EXISTS purge_expired ON idempotency_keys")
