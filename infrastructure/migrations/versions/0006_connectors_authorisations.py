"""authorisations, connectors, connector_jobs (M4)

Revision ID: 0006
Revises: 0005
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

_ORG_CTX = "current_setting('app.org_id', true)"
_NEW_TABLES = ("authorisations", "connectors", "connector_jobs")


def _ts(name: str) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
    )


def _org() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column("organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=False)


def upgrade() -> None:
    # Composite tenant FKs need a unique (organisation_id, id) target on projects.
    op.create_unique_constraint("projects_org_id_key", "projects", ["organisation_id", "id"])

    op.create_table(
        "authorisations",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("project_id", sa.Text, nullable=False),
        sa.Column("customer_signatory_name", sa.Text, nullable=False),
        sa.Column("customer_signatory_email", sa.Text, nullable=False),
        sa.Column("customer_signatory_title", sa.Text, nullable=False),
        sa.Column("signed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("document_sha256", sa.Text, nullable=False),
        sa.Column("document_evidence_id", sa.Text, nullable=True),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("environment", sa.Text, nullable=False),
        sa.Column("target_allowlist", postgresql.JSONB, nullable=False),
        sa.Column(
            "allowed_categories",
            postgresql.ARRAY(sa.Text),
            nullable=False,
            server_default=sa.text("'{}'::text[]"),
        ),
        sa.Column("destructive_allowed", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("second_approver_id", sa.Text, nullable=True),  # FK to users arrives in M8
        sa.Column("max_requests_total", sa.Integer, nullable=False),
        sa.Column("max_tokens_total", sa.BigInteger, nullable=True),
        sa.Column("max_cost_minor_units", sa.BigInteger, nullable=True),
        sa.Column("cost_currency", sa.CHAR(3), nullable=True),
        sa.Column("rate_limit_per_minute", sa.Integer, nullable=False, server_default="30"),
        sa.Column("max_concurrency", sa.Integer, nullable=False, server_default="2"),
        sa.Column(
            "allowed_windows",
            postgresql.JSONB,
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("rules_of_engagement", sa.Text, nullable=False, server_default=""),
        sa.Column("canonical_sha256", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False, server_default="active"),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.Text, nullable=True),
        sa.Column("created_by", sa.Text, nullable=False),
        _ts("created_at"),
        sa.UniqueConstraint("organisation_id", "id", name="authorisations_org_id_key"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="authorisations_project_fk",
        ),
        sa.CheckConstraint("valid_from < valid_until", name="authorisations_validity_check"),
        sa.CheckConstraint(
            "environment IN ('staging','production')", name="authorisations_environment_check"
        ),
        sa.CheckConstraint("status IN ('active','revoked')", name="authorisations_status_check"),
        sa.CheckConstraint(
            "(status = 'revoked') = (revoked_at IS NOT NULL AND revoked_reason IS NOT NULL)",
            name="authorisations_revoked_check",
        ),
        sa.CheckConstraint(
            "max_requests_total > 0 AND (max_tokens_total IS NULL OR max_tokens_total > 0)"
            " AND (max_cost_minor_units IS NULL OR max_cost_minor_units > 0)"
            " AND rate_limit_per_minute > 0 AND max_concurrency > 0",
            name="authorisations_limits_check",
        ),
        sa.CheckConstraint(
            "(max_cost_minor_units IS NULL) = (cost_currency IS NULL)",
            name="authorisations_cost_check",
        ),
        sa.CheckConstraint(
            "NOT destructive_allowed OR second_approver_id IS NOT NULL",
            name="authorisations_destructive_check",
        ),
        sa.CheckConstraint(
            "second_approver_id IS NULL OR second_approver_id ~ '^usr_[0-9A-HJKMNP-TV-Z]{26}$'",
            name="authorisations_second_approver_check",
        ),
    )
    op.create_index("authorisations_organisation_id_idx", "authorisations", ["organisation_id"])
    op.execute(
        "CREATE INDEX authorisations_org_project_idx "
        "ON authorisations (organisation_id, project_id, created_at DESC, id DESC)"
    )
    op.execute(
        "CREATE INDEX authorisations_org_created_idx "
        "ON authorisations (organisation_id, created_at DESC, id DESC)"
    )

    op.create_table(
        "connectors",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("project_id", sa.Text, nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("connector_type", sa.Text, nullable=False),
        sa.Column("connector_version", sa.Text, nullable=False),
        sa.Column("family", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False, server_default="draft"),
        sa.Column("status_reason", sa.Text, nullable=True),
        sa.Column(
            "config", postgresql.JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("credential_ref", sa.Text, nullable=True),
        sa.Column(
            "capabilities", postgresql.JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("last_validated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_health", postgresql.JSONB, nullable=True),
        sa.Column("consecutive_health_failures", sa.Integer, nullable=False, server_default="0"),
        _ts("created_at"),
        _ts("updated_at"),
        sa.UniqueConstraint("organisation_id", "id", name="connectors_org_id_key"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="connectors_project_fk",
        ),
        sa.CheckConstraint(
            "status IN ('draft','pending_authorisation','validating','active','failed',"
            "'degraded','suspended','revoked')",
            name="connectors_status_check",
        ),
    )
    op.create_index("connectors_organisation_id_idx", "connectors", ["organisation_id"])
    op.execute(
        "CREATE INDEX connectors_org_project_idx "
        "ON connectors (organisation_id, project_id, created_at DESC, id DESC)"
    )
    op.execute(
        "CREATE UNIQUE INDEX connectors_org_project_name_live_key "
        "ON connectors (organisation_id, project_id, name) WHERE status <> 'revoked'"
    )

    op.create_table(
        "connector_jobs",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("connector_id", sa.Text, nullable=False),
        sa.Column("job_type", sa.Text, nullable=False),
        sa.Column("authorisation_id", sa.Text, nullable=False),
        sa.Column("authorisation_sha256", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False, server_default="issued"),
        sa.Column("error_code", sa.Text, nullable=True),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result", postgresql.JSONB, nullable=True),
        sa.ForeignKeyConstraint(
            ["organisation_id", "connector_id"],
            ["connectors.organisation_id", "connectors.id"],
            name="connector_jobs_connector_fk",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "authorisation_id"],
            ["authorisations.organisation_id", "authorisations.id"],
            name="connector_jobs_authorisation_fk",
        ),
        sa.CheckConstraint(
            "status IN ('issued','completed','failed','cancelled','discarded')",
            name="connector_jobs_status_check",
        ),
        sa.CheckConstraint(
            "job_type IN ('connector.validate','connector.health','test.execute')",
            name="connector_jobs_job_type_check",
        ),
    )
    op.create_index("connector_jobs_organisation_id_idx", "connector_jobs", ["organisation_id"])
    op.execute(
        "CREATE INDEX connector_jobs_org_connector_idx "
        "ON connector_jobs (organisation_id, connector_id, issued_at DESC)"
    )

    for table in _NEW_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} FOR ALL "
            f"USING (organisation_id = {_ORG_CTX}) WITH CHECK (organisation_id = {_ORG_CTX})"
        )
        # db-bootstrap default privileges grant gojeta_app full DML; take back what it must not have.
        op.execute(f"REVOKE DELETE ON {table} FROM gojeta_app")

    # Authorisations are immutable: the app may only flip status/revoked_*, and a trigger
    # (which also binds the owner) allows only the one transition active -> revoked.
    op.execute("REVOKE UPDATE ON authorisations FROM gojeta_app")
    op.execute("GRANT UPDATE (status, revoked_at, revoked_reason) ON authorisations TO gojeta_app")
    op.execute(
        """
        CREATE FUNCTION authorisations_guard_update() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF OLD.status = 'active' AND NEW.status = 'revoked'
               AND NEW.revoked_at IS NOT NULL AND NEW.revoked_reason IS NOT NULL
               AND (to_jsonb(NEW) - 'status' - 'revoked_at' - 'revoked_reason')
                   = (to_jsonb(OLD) - 'status' - 'revoked_at' - 'revoked_reason')
            THEN
                RETURN NEW;
            END IF;
            RAISE EXCEPTION 'authorisations are immutable; only active -> revoked is allowed'
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER authorisations_immutable BEFORE UPDATE ON authorisations "
        "FOR EACH ROW EXECUTE FUNCTION authorisations_guard_update()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS authorisations_immutable ON authorisations")
    op.execute("DROP FUNCTION IF EXISTS authorisations_guard_update()")
    for table in ("connector_jobs", "connectors", "authorisations"):
        op.drop_table(table)  # drops policies, indexes and constraints with the table
    op.drop_constraint("projects_org_id_key", "projects", type_="unique")
