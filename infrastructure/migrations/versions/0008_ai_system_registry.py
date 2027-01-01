"""ai_systems, system_components, system_config_versions (M5)

Revision ID: 0008
Revises: 0007
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

_ORG_CTX = "current_setting('app.org_id', true)"
_NEW_TABLES = ("ai_systems", "system_components", "system_config_versions")


def _ts(name: str) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")
    )


def _org() -> sa.Column:  # type: ignore[type-arg]
    return sa.Column("organisation_id", sa.Text, sa.ForeignKey("organisations.id"), nullable=False)


def upgrade() -> None:
    op.create_table(
        "ai_systems",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("project_id", sa.Text, nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("environment", sa.Text, nullable=False),
        sa.Column("owner_contact", sa.Text, nullable=True),
        sa.Column("status", sa.Text, nullable=False, server_default="active"),
        sa.Column("current_config_version", sa.Integer, nullable=False),
        _ts("created_at"),
        _ts("updated_at"),
        sa.UniqueConstraint("organisation_id", "id", name="ai_systems_org_id_key"),
        sa.ForeignKeyConstraint(
            ["organisation_id", "project_id"],
            ["projects.organisation_id", "projects.id"],
            name="ai_systems_project_fk",
        ),
        sa.CheckConstraint(
            "environment IN ('staging','production')", name="ai_systems_environment_check"
        ),
        sa.CheckConstraint("status IN ('active','retired')", name="ai_systems_status_check"),
        sa.CheckConstraint("current_config_version >= 1", name="ai_systems_current_version_check"),
    )
    op.create_index("ai_systems_organisation_id_idx", "ai_systems", ["organisation_id"])
    op.execute(
        "CREATE INDEX ai_systems_org_project_idx "
        "ON ai_systems (organisation_id, project_id, created_at DESC, id DESC)"
    )
    op.execute(
        "CREATE UNIQUE INDEX ai_systems_org_project_name_active_key "
        "ON ai_systems (organisation_id, project_id, name) WHERE status = 'active'"
    )

    op.create_table(
        "system_components",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("system_id", sa.Text, nullable=False),
        sa.Column("component_type", sa.Text, nullable=False),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("connector_id", sa.Text, nullable=True),
        sa.Column("parent_component_id", sa.Text, nullable=True),
        sa.Column("model_provider", sa.Text, nullable=True),
        sa.Column("model_name", sa.Text, nullable=True),
        sa.Column("model_version", sa.Text, nullable=True),
        sa.Column(
            "config", postgresql.JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")
        ),
        sa.Column("in_scope", sa.Boolean, nullable=False, server_default=sa.true()),
        sa.Column("execution_location", sa.Text, nullable=False, server_default="cloud"),
        sa.Column("runner_id", sa.Text, nullable=True),  # FK to runners arrives in M13
        _ts("created_at"),
        _ts("updated_at"),
        # Target of the self-referencing parent FK: a parent must be in the same system.
        sa.UniqueConstraint(
            "organisation_id", "system_id", "id", name="system_components_org_system_id_key"
        ),
        sa.UniqueConstraint(
            "organisation_id", "system_id", "name", name="system_components_org_system_name_key"
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "system_id"],
            ["ai_systems.organisation_id", "ai_systems.id"],
            name="system_components_system_fk",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "connector_id"],
            ["connectors.organisation_id", "connectors.id"],
            name="system_components_connector_fk",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "system_id", "parent_component_id"],
            [
                "system_components.organisation_id",
                "system_components.system_id",
                "system_components.id",
            ],
            name="system_components_parent_fk",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "component_type IN ('llm','retriever','vector_store','agent','tool','data_source')",
            name="system_components_type_check",
        ),
        sa.CheckConstraint(
            "parent_component_id IS NULL OR parent_component_id <> id",
            name="system_components_parent_not_self_check",
        ),
        sa.CheckConstraint(
            "execution_location IN ('cloud','runner')",
            name="system_components_execution_location_check",
        ),
        sa.CheckConstraint(
            "runner_id IS NULL OR execution_location = 'runner'",
            name="system_components_runner_location_check",
        ),
        sa.CheckConstraint(
            "runner_id IS NULL OR runner_id ~ '^run_[0-9A-HJKMNP-TV-Z]{26}$'",
            name="system_components_runner_id_check",
        ),
    )
    op.create_index(
        "system_components_organisation_id_idx", "system_components", ["organisation_id"]
    )
    op.execute(
        "CREATE INDEX system_components_org_system_idx "
        "ON system_components (organisation_id, system_id, created_at DESC, id DESC)"
    )

    op.create_table(
        "system_config_versions",
        sa.Column("id", sa.Text, primary_key=True),
        _org(),
        sa.Column("system_id", sa.Text, nullable=False),
        sa.Column("version", sa.Integer, nullable=False),
        sa.Column("snapshot", postgresql.JSONB, nullable=False),
        sa.Column("change_summary", sa.Text, nullable=False),
        sa.Column("created_by", sa.Text, nullable=False),
        # clock_timestamp(), not now(): the writer holds the ai_systems row lock when it inserts,
        # so created_at follows version order even if its transaction started earlier.
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.UniqueConstraint(
            "system_id", "version", name="system_config_versions_system_version_key"
        ),
        # Target of ai_systems_current_version_fk.
        sa.UniqueConstraint(
            "organisation_id",
            "system_id",
            "version",
            name="system_config_versions_org_system_version_key",
        ),
        sa.ForeignKeyConstraint(
            ["organisation_id", "system_id"],
            ["ai_systems.organisation_id", "ai_systems.id"],
            name="system_config_versions_system_fk",
        ),
        sa.CheckConstraint("version >= 1", name="system_config_versions_version_check"),
    )
    op.create_index(
        "system_config_versions_organisation_id_idx",
        "system_config_versions",
        ["organisation_id"],
    )
    op.execute(
        "CREATE INDEX system_config_versions_org_system_idx "
        "ON system_config_versions (organisation_id, system_id, created_at DESC, id DESC)"
    )

    # Deferred: the system row and its version row are written in one transaction, and the
    # current version must exist at every commit.
    op.execute(
        "ALTER TABLE ai_systems ADD CONSTRAINT ai_systems_current_version_fk "
        "FOREIGN KEY (organisation_id, id, current_config_version) "
        "REFERENCES system_config_versions (organisation_id, system_id, version) "
        "DEFERRABLE INITIALLY DEFERRED"
    )

    for table in _NEW_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {table} FOR ALL "
            f"USING (organisation_id = {_ORG_CTX}) WITH CHECK (organisation_id = {_ORG_CTX})"
        )

    # db-bootstrap default privileges grant gojeta_app full DML; take back what it must not have.
    # Systems are retired, never deleted. Components keep DELETE (they are hard-deleted; earlier
    # snapshots keep their definition). Versions are append-only, for the owner too.
    op.execute("REVOKE DELETE ON ai_systems FROM gojeta_app")
    op.execute("REVOKE UPDATE, DELETE ON system_config_versions FROM gojeta_app")
    op.execute(
        "CREATE TRIGGER system_config_versions_append_only "
        "BEFORE UPDATE OR DELETE ON system_config_versions "
        "FOR EACH ROW EXECUTE FUNCTION forbid_mutation()"
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS system_config_versions_append_only ON system_config_versions"
    )
    op.drop_constraint("ai_systems_current_version_fk", "ai_systems", type_="foreignkey")
    for table in ("system_config_versions", "system_components", "ai_systems"):
        op.drop_table(table)  # drops policies, indexes and constraints with the table
