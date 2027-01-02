"""evidence artifacts, findings, reports (M7)

- evidence_artifacts: write-once metadata for objects in the object store (G-ADR-028 §1-2).
  The app role may INSERT and SELECT only; a trigger forbids UPDATE and DELETE.
- trials.evidence_id now references evidence_artifacts.
- findings (+ finding_executions, finding_evidence, finding_status_history): G-ADR-017.
  Status history is append-only.
- reports: drafts are editable; published and superseded rows change only by the
  published -> superseded transition (trigger).
- authorisations: document_evidence_id may be set once (NULL -> value); everything else stays
  immutable as before.

Revision ID: 0010
Revises: 0009
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None

_ORG_CTX = "current_setting('app.org_id', true)"
_TENANT = (
    "evidence_artifacts",
    "findings",
    "finding_executions",
    "finding_evidence",
    "finding_status_history",
    "reports",
)
_FINDING_STATUSES = (
    "'detected','triaged','confirmed','false_positive','accepted_risk',"
    "'remediation_in_progress','remediated','verified'"
)


def _ts(name: str, nullable: bool = False) -> sa.Column:  # type: ignore[type-arg]
    if nullable:
        return sa.Column(name, sa.DateTime(timezone=True), nullable=True)
    return sa.Column(
        name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
    )


def _org() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column("organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=False)


def _fk(cols: list[str], table: str, name: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["organisation_id", *cols], [f"{table}.organisation_id", f"{table}.id"], name=name
    )


_AUTH_GUARD_V2 = """
CREATE OR REPLACE FUNCTION authorisations_guard_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status = 'active' AND NEW.status = 'revoked'
       AND NEW.revoked_at IS NOT NULL AND NEW.revoked_reason IS NOT NULL
       AND (to_jsonb(NEW) - 'status' - 'revoked_at' - 'revoked_reason')
           = (to_jsonb(OLD) - 'status' - 'revoked_at' - 'revoked_reason')
    THEN
        RETURN NEW;
    END IF;
    IF OLD.document_evidence_id IS NULL AND NEW.document_evidence_id IS NOT NULL
       AND (to_jsonb(NEW) - 'document_evidence_id') = (to_jsonb(OLD) - 'document_evidence_id')
    THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'authorisations are immutable; only active -> revoked is allowed'
        USING ERRCODE = 'insufficient_privilege';
END;
$$
"""

_AUTH_GUARD_V1 = """
CREATE OR REPLACE FUNCTION authorisations_guard_update() RETURNS trigger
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

_REPORT_GUARD = """
CREATE FUNCTION reports_guard_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status = 'draft' THEN
        RETURN NEW;
    END IF;
    IF OLD.status = 'published' AND NEW.status = 'superseded'
       AND (to_jsonb(NEW) - 'status' - 'superseded_by')
           = (to_jsonb(OLD) - 'status' - 'superseded_by')
    THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'published reports are immutable; only published -> superseded is allowed'
        USING ERRCODE = 'insufficient_privilege';
END;
$$
"""


def upgrade() -> None:
    # ---------------------------------------------------------------- evidence
    op.create_table(
        "evidence_artifacts",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("project_id", sa.Text, nullable=False),
        sa.Column("assessment_id", sa.Text, nullable=True),
        sa.Column("execution_id", sa.Text, nullable=True),
        sa.Column("trial_idx", sa.Integer, nullable=True),
        sa.Column("kind", sa.Text, nullable=False),
        sa.Column("storage_key", sa.Text, nullable=False, unique=True),
        sa.Column("sha256", sa.Text, nullable=False),
        sa.Column("size_bytes", sa.BigInteger, nullable=False),
        sa.Column("content_type", sa.Text, nullable=False),
        sa.Column("redaction_mode", sa.Text, nullable=True),
        sa.Column(
            "provenance", postgresql.JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("captured_by", sa.Text, nullable=False),
        _ts("captured_at"),
        _ts("created_at"),
        sa.UniqueConstraint("organisation_id", "id", name="evidence_artifacts_org_id_key"),
        _fk(["project_id"], "projects", "evidence_artifacts_project_fk"),
        _fk(["assessment_id"], "assessments", "evidence_artifacts_assessment_fk"),
        _fk(["execution_id"], "test_executions", "evidence_artifacts_execution_fk"),
        sa.CheckConstraint(
            "kind IN ('request_response','document','log','trace','report_manifest','report_pdf')",
            name="evidence_artifacts_kind_check",
        ),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="evidence_artifacts_sha_check"),
        sa.CheckConstraint(
            "redaction_mode IS NULL OR redaction_mode IN ('full','redacted','metadata_only')",
            name="evidence_artifacts_mode_check",
        ),
    )
    op.create_index(
        "evidence_artifacts_organisation_id_idx", "evidence_artifacts", ["organisation_id"]
    )
    op.create_index(
        "evidence_artifacts_execution_idx",
        "evidence_artifacts",
        ["organisation_id", "execution_id"],
    )
    op.create_foreign_key(
        "trials_evidence_fk",
        "trials",
        "evidence_artifacts",
        ["organisation_id", "evidence_id"],
        ["organisation_id", "id"],
    )

    # ---------------------------------------------------------------- findings
    op.create_table(
        "findings",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("project_id", sa.Text, nullable=False),
        sa.Column("system_id", sa.Text, nullable=False),
        sa.Column("assessment_id", sa.Text, nullable=False),
        sa.Column("component_id", sa.Text, nullable=False),
        sa.Column("dedupe_key", sa.Text, nullable=False),
        sa.Column("previous_finding_id", sa.Text, nullable=True),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("description", sa.Text, nullable=False, server_default=""),
        sa.Column("category", sa.Text, nullable=False),
        sa.Column(
            "framework_refs",
            postgresql.JSONB,
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("severity", sa.Text, nullable=False),
        sa.Column("severity_rationale", sa.Text, nullable=False, server_default=""),
        sa.Column("confidence", sa.Text, nullable=True),
        sa.Column("failure_rate", sa.Numeric(5, 4), nullable=True),
        sa.Column("status", sa.Text, nullable=False, server_default="detected"),
        sa.Column("impact", sa.Text, nullable=False, server_default=""),
        sa.Column("reproduction_safe", sa.Text, nullable=False, server_default=""),
        sa.Column("remediation_recommendation", sa.Text, nullable=False, server_default=""),
        sa.Column("methodology_version", sa.Text, nullable=False),
        sa.Column("test_case_key", sa.Text, nullable=False),
        sa.Column("test_case_version", sa.Text, nullable=False),
        sa.Column("retest_status", sa.Text, nullable=False, server_default="none"),
        sa.Column("accepted_risk_rationale", sa.Text, nullable=True),
        sa.Column("version", sa.Integer, nullable=False, server_default="1"),
        _ts("created_at"),
        _ts("updated_at"),
        sa.UniqueConstraint("organisation_id", "id", name="findings_org_id_key"),
        sa.UniqueConstraint("assessment_id", "dedupe_key", name="findings_assessment_dedupe_key"),
        _fk(["project_id"], "projects", "findings_project_fk"),
        _fk(["assessment_id"], "assessments", "findings_assessment_fk"),
        _fk(["previous_finding_id"], "findings", "findings_previous_fk"),
        sa.CheckConstraint(f"status IN ({_FINDING_STATUSES})", name="findings_status_check"),
        sa.CheckConstraint(
            "severity IN ('critical','high','medium','low','informational')",
            name="findings_severity_check",
        ),
        sa.CheckConstraint(
            "confidence IS NULL OR confidence IN ('high','medium','low')",
            name="findings_confidence_check",
        ),
        sa.CheckConstraint(
            "retest_status IN ('none','pending','passed','failed')", name="findings_retest_check"
        ),
    )
    op.create_index("findings_organisation_id_idx", "findings", ["organisation_id"])
    op.execute(
        "CREATE INDEX findings_list_idx ON findings (organisation_id, created_at DESC, id DESC)"
    )
    op.execute("CREATE INDEX findings_dedupe_idx ON findings (organisation_id, dedupe_key)")

    op.create_table(
        "finding_executions",
        _org(),
        sa.Column("finding_id", sa.Text, nullable=False),
        sa.Column("execution_id", sa.Text, nullable=False),
        sa.Column("rationale", sa.Text, nullable=False, server_default=""),
        sa.PrimaryKeyConstraint("finding_id", "execution_id"),
        _fk(["finding_id"], "findings", "finding_executions_finding_fk"),
        _fk(["execution_id"], "test_executions", "finding_executions_execution_fk"),
    )
    op.create_table(
        "finding_evidence",
        _org(),
        sa.Column("finding_id", sa.Text, nullable=False),
        sa.Column("evidence_id", sa.Text, nullable=False),
        sa.PrimaryKeyConstraint("finding_id", "evidence_id"),
        _fk(["finding_id"], "findings", "finding_evidence_finding_fk"),
        _fk(["evidence_id"], "evidence_artifacts", "finding_evidence_evidence_fk"),
    )
    op.create_table(
        "finding_status_history",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("finding_id", sa.Text, nullable=False),
        sa.Column("from_status", sa.Text, nullable=True),
        sa.Column("to_status", sa.Text, nullable=False),
        sa.Column("actor_type", sa.Text, nullable=False),
        sa.Column("actor_id", sa.Text, nullable=False),
        sa.Column("rationale", sa.Text, nullable=False, server_default=""),
        _ts("created_at"),
        _fk(["finding_id"], "findings", "finding_status_history_finding_fk"),
    )
    op.execute(
        "CREATE INDEX finding_status_history_idx "
        "ON finding_status_history (organisation_id, finding_id, created_at, id)"
    )

    # ---------------------------------------------------------------- reports
    op.create_table(
        "reports",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("project_id", sa.Text, nullable=False),
        sa.Column("assessment_ids", postgresql.ARRAY(sa.Text), nullable=False),
        sa.Column("lineage_id", sa.Text, nullable=False),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("status", sa.Text, nullable=False, server_default="draft"),
        sa.Column("template_version", sa.Text, nullable=False),
        sa.Column("content", postgresql.JSONB, nullable=True),
        sa.Column(
            "narrative", postgresql.JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("manifest", postgresql.JSONB, nullable=True),
        sa.Column("manifest_evidence_id", sa.Text, nullable=True),
        sa.Column("pdf_evidence_id", sa.Text, nullable=True),
        sa.Column("signature", sa.Text, nullable=True),
        sa.Column("signing_key_id", sa.Text, nullable=True),
        sa.Column("superseded_by", sa.Text, nullable=True),
        sa.Column("created_by", sa.Text, nullable=False),
        sa.Column("published_by", sa.Text, nullable=True),
        _ts("published_at", nullable=True),
        _ts("created_at"),
        sa.UniqueConstraint("organisation_id", "id", name="reports_org_id_key"),
        sa.UniqueConstraint("lineage_id", "version", name="reports_lineage_version_key"),
        _fk(["project_id"], "projects", "reports_project_fk"),
        _fk(["manifest_evidence_id"], "evidence_artifacts", "reports_manifest_fk"),
        _fk(["pdf_evidence_id"], "evidence_artifacts", "reports_pdf_fk"),
        sa.CheckConstraint(
            "status IN ('draft','published','superseded')", name="reports_status_check"
        ),
        sa.CheckConstraint(
            "status = 'draft' OR (signature IS NOT NULL AND manifest IS NOT NULL"
            " AND pdf_evidence_id IS NOT NULL AND manifest_evidence_id IS NOT NULL)",
            name="reports_published_signed_check",
        ),
    )
    op.create_index("reports_organisation_id_idx", "reports", ["organisation_id"])
    op.execute(
        "CREATE INDEX reports_list_idx ON reports (organisation_id, created_at DESC, id DESC)"
    )

    # ---------------------------------------------------------------- RLS and privileges
    for table in _TENANT:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} FOR ALL "
            f"USING (organisation_id = {_ORG_CTX}) WITH CHECK (organisation_id = {_ORG_CTX})"
        )
    op.execute(
        "REVOKE UPDATE, DELETE ON evidence_artifacts, finding_status_history FROM gojeta_app"
    )
    op.execute("REVOKE DELETE ON findings, reports, finding_evidence FROM gojeta_app")
    for table in ("evidence_artifacts", "finding_status_history"):
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION forbid_mutation()"
        )
    op.execute(_REPORT_GUARD)
    op.execute(
        "CREATE TRIGGER reports_immutable BEFORE UPDATE ON reports "
        "FOR EACH ROW EXECUTE FUNCTION reports_guard_update()"
    )

    # ---------------------------------------------------------------- authorisation document
    op.execute(_AUTH_GUARD_V2)
    op.execute("GRANT UPDATE (document_evidence_id) ON authorisations TO gojeta_app")
    op.create_foreign_key(
        "authorisations_document_fk",
        "authorisations",
        "evidence_artifacts",
        ["organisation_id", "document_evidence_id"],
        ["organisation_id", "id"],
    )


def downgrade() -> None:
    op.drop_constraint("authorisations_document_fk", "authorisations", type_="foreignkey")
    op.execute("REVOKE UPDATE (document_evidence_id) ON authorisations FROM gojeta_app")
    op.execute(_AUTH_GUARD_V1)
    op.drop_constraint("trials_evidence_fk", "trials", type_="foreignkey")
    for table in (
        "reports",
        "finding_status_history",
        "finding_evidence",
        "finding_executions",
        "findings",
        "evidence_artifacts",
    ):
        op.drop_table(table)
    op.execute("DROP FUNCTION IF EXISTS reports_guard_update()")
