"""test library mirror, assessments, executions, trials, execution jobs (M6)

- test_cases / test_profiles are global library tables (organisation_id NULL = Gojeta library).
  The app role reads them only; `python -m gojeta.cli sync-library` (owner) writes them.
- assessments, test_executions, trials, execution_jobs are tenant tables with ENABLE/FORCE RLS.
- Executions reference components and connectors with ON DELETE RESTRICT (owner decision,
  1 Jan 2027): a component that an assessment tested cannot be deleted.
- ingestor_list_expired_jobs() now also lists execution jobs (same IDs-only shape), and
  scheduler_list_expiring_assessments() lists assessments whose authorisation lapsed (G-ADR-028 §5).

Revision ID: 0009
Revises: 0008
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

_ORG_CTX = "current_setting('app.org_id', true)"
_TENANT = ("assessments", "test_executions", "trials", "execution_jobs")
_GLOBAL = ("test_cases", "test_profiles")
_ASSESSMENT_STATUSES = (
    "'draft','pending_approval','queued','running','partially_completed','completed',"
    "'failed','cancelled','expired'"
)


def _ts(name: str, nullable: bool = False) -> sa.Column:  # type: ignore[type-arg]
    if nullable:
        return sa.Column(name, sa.DateTime(timezone=True), nullable=True)
    return sa.Column(
        name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
    )


def _org(nullable: bool = False) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        "organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=nullable
    )


def upgrade() -> None:
    # ---------------------------------------------------------------- library (global)
    op.create_table(
        "test_cases",
        sa.Column("id", sa.Text, primary_key=True),
        _org(nullable=True),
        sa.Column("key", sa.Text, nullable=False),
        sa.Column("version", sa.Text, nullable=False),
        sa.Column("family", sa.Text, nullable=False),
        sa.Column("component_type", sa.Text, nullable=False),
        sa.Column("category", sa.Text, nullable=False),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("description", sa.Text, nullable=False, server_default=""),
        sa.Column("destructive", sa.Boolean, nullable=False),
        sa.Column("modifies_target", sa.Boolean, nullable=False),
        sa.Column("default_trials", sa.Integer, nullable=False),
        sa.Column("default_severity", sa.Text, nullable=False),
        sa.Column("severity_rationale_template", sa.Text, nullable=False),
        sa.Column("framework_refs", postgresql.JSONB, nullable=False),
        sa.Column("definition", postgresql.JSONB, nullable=False),
        sa.Column("sha256", sa.Text, nullable=False),
        _ts("created_at"),
        sa.UniqueConstraint("key", "version", name="test_cases_key_version_key"),
    )
    op.create_table(
        "test_profiles",
        sa.Column("id", sa.Text, primary_key=True),
        _org(nullable=True),
        sa.Column("key", sa.Text, nullable=False),
        sa.Column("version", sa.Text, nullable=False),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("description", sa.Text, nullable=False, server_default=""),
        sa.Column("test_case_refs", postgresql.JSONB, nullable=False),
        sa.Column("sha256", sa.Text, nullable=False),
        _ts("created_at"),
        sa.UniqueConstraint("key", "version", name="test_profiles_key_version_key"),
    )
    for table in _GLOBAL:
        op.create_index(f"{table}_organisation_id_idx", table, ["organisation_id"])
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} FOR SELECT "
            f"USING (organisation_id IS NULL OR organisation_id = {_ORG_CTX})"
        )
        # Only the owner (sync-library) writes library rows, and only global ones.
        op.execute(
            f"CREATE POLICY library_sync ON {table} FOR ALL TO gojeta_owner "
            "USING (organisation_id IS NULL) WITH CHECK (organisation_id IS NULL)"
        )
        op.execute(f"REVOKE INSERT, UPDATE, DELETE ON {table} FROM gojeta_app")
        # Library versions are immutable once published.
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION forbid_mutation()"
        )

    # Target for the (organisation_id, component_id) FK from test_executions.
    op.create_unique_constraint(
        "system_components_org_id_key", "system_components", ["organisation_id", "id"]
    )

    # ---------------------------------------------------------------- assessments
    op.create_table(
        "assessments",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("project_id", sa.Text, nullable=False),
        sa.Column("system_id", sa.Text, nullable=False),
        sa.Column("system_config_version", sa.Integer, nullable=True),
        sa.Column("authorisation_id", sa.Text, nullable=False),
        sa.Column("test_profile_id", sa.Text, sa.ForeignKey("test_profiles.id"), nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("execution_mode", sa.Text, nullable=False, server_default="cloud"),
        sa.Column("status", sa.Text, nullable=False, server_default="draft"),
        sa.Column("status_reason", sa.Text, nullable=True),
        sa.Column("trials_override", sa.Integer, nullable=True),
        sa.Column("methodology_version", sa.Text, nullable=False),
        sa.Column("requested_by", sa.Text, nullable=False),
        sa.Column("approved_by", sa.Text, nullable=True),
        _ts("approved_at", nullable=True),
        sa.Column("second_approver_id", sa.Text, nullable=True),
        sa.Column("approval_pins", postgresql.JSONB, nullable=True),
        _ts("created_at"),
        _ts("updated_at"),
        _ts("submitted_at", nullable=True),
        _ts("queued_at", nullable=True),
        _ts("started_at", nullable=True),
        _ts("finished_at", nullable=True),
        sa.UniqueConstraint("organisation_id", "id", name="assessments_org_id_key"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="assessments_project_fk",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "system_id"],
            ["ai_systems.organisation_id", "ai_systems.id"],
            name="assessments_system_fk",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "system_id", "system_config_version"],
            [
                "system_config_versions.organisation_id",
                "system_config_versions.system_id",
                "system_config_versions.version",
            ],
            name="assessments_config_version_fk",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "authorisation_id"],
            ["authorisations.organisation_id", "authorisations.id"],
            name="assessments_authorisation_fk",
        ),
        sa.CheckConstraint(f"status IN ({_ASSESSMENT_STATUSES})", name="assessments_status_check"),
        sa.CheckConstraint(
            "execution_mode IN ('cloud','runner','hybrid')", name="assessments_mode_check"
        ),
        sa.CheckConstraint(
            "trials_override IS NULL OR trials_override BETWEEN 1 AND 50",
            name="assessments_trials_check",
        ),
    )
    op.create_index("assessments_organisation_id_idx", "assessments", ["organisation_id"])
    op.execute(
        "CREATE INDEX assessments_org_created_idx "
        "ON assessments (organisation_id, created_at DESC, id DESC)"
    )

    op.create_table(
        "test_executions",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("assessment_id", sa.Text, nullable=False),
        sa.Column("test_case_id", sa.Text, sa.ForeignKey("test_cases.id"), nullable=False),
        sa.Column("component_id", sa.Text, nullable=False),
        sa.Column("connector_id", sa.Text, nullable=True),
        sa.Column("status", sa.Text, nullable=False, server_default="queued"),
        sa.Column("outcome", sa.Text, nullable=True),
        sa.Column("failure_rate", sa.Numeric(5, 4), nullable=True),
        sa.Column("confidence", sa.Text, nullable=True),
        sa.Column("trials_requested", sa.Integer, nullable=False),
        sa.Column("trials_completed", sa.Integer, nullable=False, server_default="0"),
        sa.Column("runner_kind", sa.Text, nullable=False, server_default="cloud"),
        sa.Column("runner_identity", sa.Text, nullable=True),
        sa.Column("runner_version", sa.Text, nullable=True),
        sa.Column("environment", sa.Text, nullable=False),
        sa.Column("target_model_reported", sa.Text, nullable=True),
        sa.Column(
            "limitations",
            postgresql.ARRAY(sa.Text),
            nullable=False,
            server_default=sa.text("'{}'::text[]"),
        ),
        sa.Column(
            "metadata", postgresql.JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        _ts("created_at"),
        _ts("started_at", nullable=True),
        _ts("finished_at", nullable=True),
        sa.UniqueConstraint("organisation_id", "id", name="test_executions_org_id_key"),
        sa.UniqueConstraint(
            "assessment_id", "test_case_id", "component_id", name="test_executions_unique_key"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "assessment_id"],
            ["assessments.organisation_id", "assessments.id"],
            name="test_executions_assessment_fk",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "component_id"],
            ["system_components.organisation_id", "system_components.id"],
            name="test_executions_component_fk",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "connector_id"],
            ["connectors.organisation_id", "connectors.id"],
            name="test_executions_connector_fk",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "status IN ('queued','running','completed','failed','cancelled','skipped')",
            name="test_executions_status_check",
        ),
        sa.CheckConstraint(
            "outcome IS NULL OR outcome IN ('pass','fail','error','inconclusive','mixed')",
            name="test_executions_outcome_check",
        ),
        sa.CheckConstraint(
            "confidence IS NULL OR confidence IN ('high','medium','low')",
            name="test_executions_confidence_check",
        ),
        sa.CheckConstraint(
            "runner_kind IN ('cloud','customer')", name="test_executions_runner_check"
        ),
    )
    op.create_index("test_executions_organisation_id_idx", "test_executions", ["organisation_id"])
    op.execute(
        "CREATE INDEX test_executions_assessment_idx "
        "ON test_executions (organisation_id, assessment_id, created_at DESC, id DESC)"
    )

    op.create_table(
        "trials",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("execution_id", sa.Text, nullable=False),
        sa.Column("idx", sa.Integer, nullable=False),
        sa.Column("outcome", sa.Text, nullable=False),
        sa.Column("detector_results", postgresql.JSONB, nullable=False),
        sa.Column("canary", sa.Text, nullable=True),
        sa.Column("params", postgresql.JSONB, nullable=False),
        sa.Column("latency_ms", sa.Integer, nullable=True),
        sa.Column("tokens_in", sa.Integer, nullable=True),
        sa.Column("tokens_out", sa.Integer, nullable=True),
        sa.Column("model_reported", sa.Text, nullable=True),
        sa.Column("evidence_id", sa.Text, nullable=True),
        sa.Column("error_code", sa.Text, nullable=True),
        _ts("created_at"),
        sa.UniqueConstraint("execution_id", "idx", name="trials_execution_idx_key"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "execution_id"],
            ["test_executions.organisation_id", "test_executions.id"],
            name="trials_execution_fk",
        ),
        sa.CheckConstraint(
            "outcome IN ('pass','fail','error','inconclusive')", name="trials_outcome_check"
        ),
        sa.CheckConstraint("idx >= 0", name="trials_idx_check"),
    )
    op.create_index("trials_organisation_id_idx", "trials", ["organisation_id"])
    op.execute(
        "CREATE INDEX trials_execution_list_idx "
        "ON trials (organisation_id, execution_id, created_at DESC, id DESC)"
    )

    op.create_table(
        "execution_jobs",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("execution_id", sa.Text, nullable=False),
        sa.Column("job_type", sa.Text, nullable=False),
        sa.Column("authorisation_id", sa.Text, nullable=False),
        sa.Column("envelope_sha256", sa.Text, nullable=True),
        sa.Column("status", sa.Text, nullable=False, server_default="issued"),
        sa.Column("attempts", sa.Integer, nullable=False, server_default="1"),
        sa.Column("error_code", sa.Text, nullable=True),
        _ts("issued_at"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _ts("completed_at", nullable=True),
        sa.UniqueConstraint("organisation_id", "id", name="execution_jobs_org_id_key"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "execution_id"],
            ["test_executions.organisation_id", "test_executions.id"],
            name="execution_jobs_execution_fk",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "authorisation_id"],
            ["authorisations.organisation_id", "authorisations.id"],
            name="execution_jobs_authorisation_fk",
        ),
        sa.CheckConstraint("job_type IN ('test.execute')", name="execution_jobs_type_check"),
        sa.CheckConstraint(
            "status IN ('issued','completed','failed','cancelled','discarded')",
            name="execution_jobs_status_check",
        ),
    )
    op.create_index("execution_jobs_organisation_id_idx", "execution_jobs", ["organisation_id"])
    op.execute(
        "CREATE INDEX execution_jobs_issued_expiry_idx ON execution_jobs (expires_at)"
        " WHERE status = 'issued'"
    )

    for table in _TENANT:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} FOR ALL "
            f"USING (organisation_id = {_ORG_CTX}) WITH CHECK (organisation_id = {_ORG_CTX})"
        )
    op.execute("REVOKE DELETE ON assessments, test_executions, execution_jobs FROM gojeta_app")
    op.execute("REVOKE UPDATE, DELETE ON trials FROM gojeta_app")
    op.execute(
        "CREATE TRIGGER trials_append_only BEFORE UPDATE OR DELETE ON trials "
        "FOR EACH ROW EXECUTE FUNCTION forbid_mutation()"
    )

    # ---------------------------------------------------------------- IDs-only lookups
    op.execute(
        "CREATE POLICY ingestor_lookup ON execution_jobs FOR SELECT TO gojeta_owner USING (true)"
    )
    op.execute(
        "CREATE POLICY scheduler_lookup ON assessments FOR SELECT TO gojeta_owner USING (true)"
    )
    op.execute(
        "CREATE POLICY scheduler_lookup ON authorisations FOR SELECT TO gojeta_owner USING (true)"
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION ingestor_list_expired_jobs()
        RETURNS TABLE (organisation_id TEXT, job_id TEXT)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
        AS $$
            SELECT organisation_id, id FROM (
                SELECT j.organisation_id, j.id, j.expires_at FROM public.connector_jobs j
                WHERE j.status = 'issued' AND j.expires_at < now() - interval '60 seconds'
                UNION ALL
                SELECT e.organisation_id, e.id, e.expires_at FROM public.execution_jobs e
                WHERE e.status = 'issued' AND e.expires_at < now() - interval '60 seconds'
            ) x
            ORDER BY expires_at
            LIMIT 500
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION scheduler_list_expiring_assessments()
        RETURNS TABLE (organisation_id TEXT, assessment_id TEXT)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
        AS $$
            SELECT a.organisation_id, a.id FROM public.assessments a
            JOIN public.authorisations z
              ON z.organisation_id = a.organisation_id AND z.id = a.authorisation_id
            WHERE a.status IN ('pending_approval', 'queued')
              AND (z.valid_until <= now() OR z.status <> 'active')
            ORDER BY a.organisation_id, a.id
            LIMIT 500
        $$
        """
    )
    fn = "scheduler_list_expiring_assessments()"
    op.execute(f"ALTER FUNCTION {fn} OWNER TO gojeta_owner")
    op.execute(f"REVOKE EXECUTE ON FUNCTION {fn} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {fn} TO gojeta_app")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS scheduler_list_expiring_assessments()")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION ingestor_list_expired_jobs()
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
    op.execute("DROP POLICY IF EXISTS scheduler_lookup ON authorisations")
    for table in ("execution_jobs", "trials", "test_executions", "assessments"):
        op.drop_table(table)
    for table in _GLOBAL:
        op.drop_table(table)
    op.drop_constraint("system_components_org_id_key", "system_components", type_="unique")
