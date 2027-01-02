"""adaptive attacks and imported test sets (M11A, G-ADR-029)

- assessments.attacker_connector_id: the customer-chosen attacker model (an LLM connector in the
  same project) for `adaptive-*` cases; RESTRICT so a used connector cannot be deleted.
- custom_test_sets: project-scoped prompt sets imported from promptfoo red-team output
  (tenant table, ENABLE/FORCE RLS). Immutable once written (new import = new set).
- assessments.custom_test_set_id: an imported set to run alongside the profile.

Revision ID: 0013
Revises: 0012
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

_ORG_CTX = "current_setting('app.org_id', true)"


def upgrade() -> None:
    op.create_table(
        "custom_test_sets",
        sa.Column("id", sa.Text, primary_key=True),
        sa.Column("organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=False),
        sa.Column("project_id", sa.Text, nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("source", sa.Text, nullable=False),
        sa.Column("source_version", sa.Text, nullable=True),
        sa.Column("prompts", postgresql.JSONB, nullable=False),
        sa.Column("prompt_count", sa.Integer, nullable=False),
        sa.Column("sha256", sa.Text, nullable=False),
        sa.Column("created_by", sa.Text, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("now()")),
        sa.UniqueConstraint("organisation_id", "id", name="custom_test_sets_org_id_key"),
        sa.ForeignKeyConstraint(["organisation_id", "project_id"],
                                ["projects.organisation_id", "projects.id"],
                                name="custom_test_sets_project_fk"),
        sa.CheckConstraint("source IN ('promptfoo')", name="custom_test_sets_source_check"),
        sa.CheckConstraint("prompt_count BETWEEN 1 AND 500", name="custom_test_sets_count_check"),
    )  # fmt: skip
    op.create_index("custom_test_sets_organisation_id_idx", "custom_test_sets", ["organisation_id"])
    op.execute("ALTER TABLE custom_test_sets ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE custom_test_sets FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY tenant_isolation ON custom_test_sets FOR ALL "
        f"USING (organisation_id = {_ORG_CTX}) WITH CHECK (organisation_id = {_ORG_CTX})"
    )
    op.execute("REVOKE UPDATE, DELETE ON custom_test_sets FROM gojeta_app")

    op.add_column("assessments", sa.Column("attacker_connector_id", sa.Text, nullable=True))
    op.add_column("assessments", sa.Column("custom_test_set_id", sa.Text, nullable=True))
    op.create_foreign_key(
        "assessments_attacker_fk", "assessments", "connectors",
        ["organisation_id", "attacker_connector_id"], ["organisation_id", "id"], ondelete="RESTRICT",
    )  # fmt: skip
    op.create_foreign_key(
        "assessments_test_set_fk", "assessments", "custom_test_sets",
        ["organisation_id", "custom_test_set_id"], ["organisation_id", "id"], ondelete="RESTRICT",
    )  # fmt: skip


def downgrade() -> None:
    op.drop_constraint("assessments_test_set_fk", "assessments", type_="foreignkey")
    op.drop_constraint("assessments_attacker_fk", "assessments", type_="foreignkey")
    op.drop_column("assessments", "custom_test_set_id")
    op.drop_column("assessments", "attacker_connector_id")
    op.drop_table("custom_test_sets")
