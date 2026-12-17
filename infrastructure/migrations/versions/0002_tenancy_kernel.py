"""tenancy kernel: organisations, projects, api_keys, audit_events, idempotency_keys

Forced row-level security on every tenant table, append-only audit trail, and the
single SECURITY DEFINER function used to look up an API key before the tenant is known.

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

_TENANT_TABLES = ("projects", "api_keys", "audit_events", "idempotency_keys")
_ORG_CTX = "current_setting('app.org_id', true)"


def _ts(name: str) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
    )


def upgrade() -> None:
    op.create_table(
        "organisations",
        sa.Column("id", sa.Text, primary_key=True),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("slug", sa.Text, nullable=False, unique=True),
        sa.Column("kind", sa.Text, nullable=False, server_default="customer"),
        sa.Column(
            "policy",
            postgresql.JSONB,
            nullable=False,
            server_default=sa.text(
                "jsonb_build_object('evidence_mode', 'redacted', "
                "'allow_judge_model_transfer', false, 'retention_days', 365)"
            ),
        ),
        _ts("created_at"),
        _ts("updated_at"),
        sa.CheckConstraint("kind IN ('gojeta','customer')", name="organisations_kind_check"),
    )
    op.create_table(
        "projects",
        sa.Column("id", sa.Text, primary_key=True),
        sa.Column("organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("engagement_type", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False),
        sa.Column("starts_on", sa.Date, nullable=True),
        sa.Column("ends_on", sa.Date, nullable=True),
        _ts("created_at"),
        _ts("updated_at"),
        sa.CheckConstraint(
            "engagement_type IN ('risk_snapshot','red_team','certin_readiness','continuous','value_audit')",
            name="projects_engagement_type_check",
        ),
        sa.CheckConstraint("status IN ('active','archived')", name="projects_status_check"),
    )
    op.create_table(
        "api_keys",
        sa.Column("id", sa.Text, primary_key=True),
        sa.Column("organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("prefix", sa.Text, nullable=False, unique=True),
        sa.Column("secret_hash", sa.Text, nullable=False),
        sa.Column("scopes", postgresql.ARRAY(sa.Text), nullable=False),
        sa.Column("created_by", sa.Text, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        _ts("created_at"),
    )
    op.create_table(
        "audit_events",
        sa.Column("id", sa.Text, primary_key=True),
        sa.Column("organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=False),
        _ts("occurred_at"),
        sa.Column("actor_type", sa.Text, nullable=False),
        sa.Column("actor_id", sa.Text, nullable=False),
        sa.Column("action", sa.Text, nullable=False),
        sa.Column("resource_type", sa.Text, nullable=False),
        sa.Column("resource_id", sa.Text, nullable=False),
        sa.Column("request_id", sa.Text, nullable=False),
        sa.Column("ip", postgresql.INET, nullable=True),
        sa.Column("user_agent", sa.Text, nullable=True),
        sa.Column("outcome", sa.Text, nullable=False),
        sa.Column(
            "details", postgresql.JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.CheckConstraint(
            "actor_type IN ('api_key','user','operator','service','system')",
            name="audit_events_actor_type_check",
        ),
        sa.CheckConstraint(
            "outcome IN ('success','denied','error')", name="audit_events_outcome_check"
        ),
    )
    op.create_table(
        "idempotency_keys",
        sa.Column("organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=False),
        sa.Column("key", sa.Text, nullable=False),
        sa.Column("request_hash", sa.Text, nullable=False),
        sa.Column("response_status", sa.Integer, nullable=True),
        sa.Column("response_body", postgresql.JSONB, nullable=True),
        _ts("created_at"),
        sa.PrimaryKeyConstraint("organisation_id", "key"),
    )

    op.execute(
        "CREATE INDEX projects_org_created_idx ON projects (organisation_id, created_at DESC, id DESC)"
    )
    op.execute(
        "CREATE INDEX audit_events_org_occurred_idx "
        "ON audit_events (organisation_id, occurred_at DESC, id DESC)"
    )

    # Row-level security. FORCE applies the policies to the table owner as well.
    op.execute("ALTER TABLE organisations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE organisations FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON organisations FOR ALL "
        f"USING (id = {_ORG_CTX}) WITH CHECK (id = {_ORG_CTX})"
    )
    for table in _TENANT_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} FOR ALL "
            f"USING (organisation_id = {_ORG_CTX}) WITH CHECK (organisation_id = {_ORG_CTX})"
        )

    # auth_lookup_api_key() runs as gojeta_owner (SECURITY DEFINER), but the owner is
    # itself subject to FORCE RLS. To let the function read api_keys across tenants
    # (the tenant is unknown until the key is found) we add a SELECT-only permissive
    # policy scoped to the gojeta_owner role. It is OR-ed with tenant_isolation.
    # gojeta_app never matches it, so direct app queries stay tenant-scoped.
    op.execute("CREATE POLICY auth_lookup ON api_keys FOR SELECT TO gojeta_owner USING (true)")

    # Append-only audit trail.
    op.execute(
        """
        CREATE FUNCTION forbid_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events "
        "FOR EACH ROW EXECUTE FUNCTION forbid_mutation()"
    )
    op.execute("REVOKE UPDATE, DELETE ON audit_events FROM gojeta_app")

    op.execute(
        """
        CREATE FUNCTION auth_lookup_api_key(p_prefix TEXT)
        RETURNS TABLE (
            key_id TEXT, organisation_id TEXT, secret_hash TEXT,
            scopes TEXT[], expires_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ
        )
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
        AS $$
            SELECT k.id, k.organisation_id, k.secret_hash, k.scopes, k.expires_at, k.revoked_at
            FROM public.api_keys k WHERE k.prefix = p_prefix
        $$
        """
    )
    op.execute("ALTER FUNCTION auth_lookup_api_key(TEXT) OWNER TO gojeta_owner")
    op.execute("REVOKE EXECUTE ON FUNCTION auth_lookup_api_key(TEXT) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION auth_lookup_api_key(TEXT) TO gojeta_app")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS auth_lookup_api_key(TEXT)")
    op.execute("DROP TRIGGER IF EXISTS audit_events_append_only ON audit_events")
    op.execute("DROP FUNCTION IF EXISTS forbid_mutation()")
    for table in ("idempotency_keys", "audit_events", "api_keys", "projects", "organisations"):
        op.drop_table(table)  # drops policies, indexes and constraints with the table
