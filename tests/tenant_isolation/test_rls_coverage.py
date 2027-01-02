from typing import Any

import psycopg


def test_rls_enabled_and_forced_on_every_tenant_table(migrated_db: Any) -> None:
    with psycopg.connect(migrated_db.admin_url.replace("+psycopg", "")) as c:
        rows = c.execute(
            """SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c
               JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
               WHERE c.relkind = 'r' AND (
                   c.relname = 'organisations' OR EXISTS (
                       SELECT 1 FROM information_schema.columns k
                       WHERE k.table_schema = 'public' AND k.table_name = c.relname
                         AND k.column_name = 'organisation_id'))"""
        ).fetchall()
        policies = {
            r[0]
            for r in c.execute(
                "SELECT tablename FROM pg_policies WHERE schemaname='public' AND policyname='tenant_isolation'"
            ).fetchall()
        }
    names = {r[0] for r in rows}
    assert names >= {
        "organisations",
        "projects",
        "api_keys",
        "audit_events",
        "idempotency_keys",
        "secrets",
        "authorisations",
        "connectors",
        "connector_jobs",
        "ai_systems",
        "system_components",
        "system_config_versions",
        "assessments",
        "test_executions",
        "trials",
        "execution_jobs",
        "evidence_artifacts",
        "findings",
        "finding_executions",
        "finding_evidence",
        "finding_status_history",
        "reports",
    }
    assert all(r[1] and r[2] for r in rows), rows
    assert names <= policies, names - policies
