"""scheduler and ingestor ID lookups (M4 Task 6)

Two IDs-only SECURITY DEFINER functions, mirroring auth_lookup_api_key (0002):

- scheduler_list_health_targets(): (organisation_id, connector_id) of every active or degraded
  connector, for the health scheduler.
- ingestor_list_expired_jobs(): (organisation_id, job_id) of `issued` connector jobs more than
  60 s past expires_at, for the ingestor's expiry sweep.

Both run as gojeta_owner, which FORCE RLS also binds, so each needs an owner-only SELECT policy
(OR-ed with tenant_isolation; gojeta_app never matches it). They return identifiers only, never
configuration, credentials or results; every follow-up read runs in a tenant transaction.

Revision ID: 0007
Revises: 0006
"""

from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE POLICY scheduler_lookup ON connectors FOR SELECT TO gojeta_owner USING (true)"
    )
    op.execute(
        "CREATE POLICY ingestor_lookup ON connector_jobs FOR SELECT TO gojeta_owner USING (true)"
    )
    op.execute(
        """
        CREATE FUNCTION scheduler_list_health_targets()
        RETURNS TABLE (organisation_id TEXT, connector_id TEXT)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
        AS $$
            SELECT c.organisation_id, c.id FROM public.connectors c
            WHERE c.status IN ('active', 'degraded')
            ORDER BY c.organisation_id, c.id
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION ingestor_list_expired_jobs()
        RETURNS TABLE (organisation_id TEXT, job_id TEXT)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
        AS $$
            SELECT j.organisation_id, j.id FROM public.connector_jobs j
            WHERE j.status = 'issued' AND j.expires_at < now() - interval '60 seconds'
            ORDER BY j.expires_at
            LIMIT 500
        $$
        """
    )
    op.execute(
        "CREATE INDEX connector_jobs_issued_expiry_idx ON connector_jobs (expires_at)"
        " WHERE status = 'issued'"
    )
    for fn in ("scheduler_list_health_targets()", "ingestor_list_expired_jobs()"):
        op.execute(f"ALTER FUNCTION {fn} OWNER TO gojeta_owner")
        op.execute(f"REVOKE EXECUTE ON FUNCTION {fn} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {fn} TO gojeta_app")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS connector_jobs_issued_expiry_idx")
    op.execute("DROP FUNCTION IF EXISTS ingestor_list_expired_jobs()")
    op.execute("DROP FUNCTION IF EXISTS scheduler_list_health_targets()")
    op.execute("DROP POLICY IF EXISTS ingestor_lookup ON connector_jobs")
    op.execute("DROP POLICY IF EXISTS scheduler_lookup ON connectors")
