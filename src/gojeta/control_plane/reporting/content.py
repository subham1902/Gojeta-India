"""Assemble ``ReportContent`` from the database (ROADMAP M7). Read-only.

Only G-ADR-017 report-eligible findings are included; false positives appear as a count.
Framework references count as reviewed only when the library records ``verified_on``.
"""

import json
from collections import defaultdict
from typing import Any

from sqlalchemy import Connection, text

from gojeta.common.time import utcnow
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.findings.state import REPORTABLE
from gojeta.control_plane.reporting.models import (
    AuthorisationSummary,
    CoverageRow,
    ExclusionItem,
    FrameworkMapping,
    ReportContent,
    ReportFinding,
    ScopeComponent,
    ScopeSystem,
)

__all__ = ["build_content"]


def _scope(conn: Connection, org: str, assessments: list[Any]) -> list[ScopeSystem]:
    out: list[ScopeSystem] = []
    seen: set[tuple[str, int | None]] = set()
    for a in assessments:
        key = (a.system_id, a.system_config_version)
        if key in seen:
            continue
        seen.add(key)
        snap = conn.execute(
            text(
                "SELECT snapshot FROM system_config_versions WHERE organisation_id = :o"
                " AND system_id = :s AND version = :v"
            ),
            {"o": org, "s": a.system_id, "v": a.system_config_version},
        ).scalar_one_or_none()
        if snap is None:  # not pinned (never approved): fall back to the live registry
            sysrow = conn.execute(
                text("SELECT id, name, environment FROM ai_systems WHERE id = :s"
                     " AND organisation_id = :o"),
                {"s": a.system_id, "o": org},
            ).one()  # fmt: skip
            comps = [
                dict(r._mapping)
                for r in conn.execute(
                    text(
                        "SELECT id, name, component_type, model_provider, model_name, in_scope"
                        " FROM system_components WHERE system_id = :s AND organisation_id = :o"
                        " ORDER BY id"
                    ),
                    {"s": a.system_id, "o": org},
                )
            ]
            system = {"id": sysrow.id, "name": sysrow.name, "environment": sysrow.environment}
        else:
            system, comps = snap["system"], snap["components"]
        out.append(
            ScopeSystem(
                id=system["id"],
                name=system["name"],
                environment=system["environment"],
                config_version=a.system_config_version,
                components=[
                    ScopeComponent.model_validate(
                        {k: c.get(k) for k in ScopeComponent.model_fields if c.get(k) is not None}
                    )
                    for c in comps
                ],
            )
        )
    return out


def build_content(
    conn: Connection,
    ctx: RequestContext,
    *,
    project_id: str,
    assessment_ids: list[str],
    narrative: dict[str, str],
) -> ReportContent:
    org = ctx.organisation_id
    names = conn.execute(
        text(
            "SELECT o.name AS org_name, o.policy, p.name AS project_name FROM organisations o"
            " JOIN projects p ON p.organisation_id = o.id WHERE o.id = :o AND p.id = :p"
        ),
        {"o": org, "p": project_id},
    ).one()
    assessments = list(
        conn.execute(
            text(
                "SELECT a.id, a.system_id, a.system_config_version, a.authorisation_id,"
                " a.methodology_version, tp.key AS profile_key, tp.version AS profile_version"
                " FROM assessments a JOIN test_profiles tp ON tp.id = a.test_profile_id"
                " WHERE a.organisation_id = :o AND a.id = ANY(:ids) ORDER BY a.created_at, a.id"
            ),
            {"o": org, "ids": assessment_ids},
        )
    )
    auth_ids = sorted({a.authorisation_id for a in assessments})
    auths = [
        AuthorisationSummary(
            id=r.id,
            signatory_name=r.customer_signatory_name,
            signatory_title=r.customer_signatory_title,
            signed_at=r.signed_at,
            valid_from=r.valid_from,
            valid_until=r.valid_until,
            environment=r.environment,
            allowed_categories=list(r.allowed_categories),
            destructive_allowed=r.destructive_allowed,
            max_requests_total=r.max_requests_total,
            max_tokens_total=r.max_tokens_total,
            rate_limit_per_minute=r.rate_limit_per_minute,
            document_attached=r.document_evidence_id is not None,
        )
        for r in conn.execute(
            text(
                "SELECT * FROM authorisations WHERE organisation_id = :o AND id = ANY(:ids)"
                " ORDER BY id"
            ),
            {"o": org, "ids": auth_ids},
        )
    ]
    execs = list(
        conn.execute(
            text(
                "SELECT e.id, e.status, e.limitations, t.key, t.category, t.definition,"
                " c.name AS component_name FROM test_executions e"
                " JOIN test_cases t ON t.id = e.test_case_id"
                " JOIN system_components c ON c.organisation_id = e.organisation_id"
                "  AND c.id = e.component_id"
                " WHERE e.organisation_id = :o AND e.assessment_id = ANY(:ids)"
                " ORDER BY t.category, t.key, e.id"
            ),
            {"o": org, "ids": assessment_ids},
        )
    )
    coverage: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    exclusions: list[ExclusionItem] = []
    limitations: list[str] = []
    mapping: dict[tuple[str, str, str], dict[str, Any]] = {}
    for e in execs:
        coverage[e.category][1] += 1
        if e.status in ("completed",):
            coverage[e.category][0] += 1
        if e.status in ("skipped", "failed", "cancelled"):
            reason = "; ".join(e.limitations or []) or e.status
            exclusions.append(ExclusionItem(test_case_key=e.key,
                                            component_name=e.component_name, reason=reason))  # fmt: skip
        elif e.limitations:
            limitations += [f"{e.key} on {e.component_name}: {x}" for x in e.limitations]
        for ref in e.definition.get("framework_refs", []):
            k = (ref["framework"], ref["version"], ref["requirement"])
            m = mapping.setdefault(k, {"tests": set(), "verified": ref.get("verified_on")})
            m["tests"].add(e.key)
    findings = list(
        conn.execute(
            text(
                "SELECT f.*, c.name AS component_name,"
                " ARRAY(SELECT jsonb_build_object('id', v.id, 'sha256', v.sha256)::text"
                "  FROM finding_evidence fe JOIN evidence_artifacts v"
                "  ON v.organisation_id = fe.organisation_id AND v.id = fe.evidence_id"
                "  WHERE fe.finding_id = f.id AND fe.organisation_id = f.organisation_id"
                "  ORDER BY v.id) AS evidence"
                " FROM findings f JOIN system_components c"
                "  ON c.organisation_id = f.organisation_id AND c.id = f.component_id"
                " WHERE f.organisation_id = :o AND f.assessment_id = ANY(:ids)"
                " ORDER BY f.created_at, f.id"
            ),
            {"o": org, "ids": assessment_ids},
        )
    )
    by_sev: dict[str, list[ReportFinding]] = defaultdict(list)
    false_positives = 0
    for f in findings:
        if f.status == "false_positive":
            false_positives += 1
            continue
        if f.status not in REPORTABLE:
            continue
        by_sev[f.severity].append(
            ReportFinding(
                id=f.id,
                title=f.title,
                severity=f.severity,
                status=f.status,
                confidence=f.confidence,
                failure_rate=None if f.failure_rate is None else str(f.failure_rate),
                category=f.category,
                component_name=f.component_name,
                test_case=f"{f.test_case_key}@{f.test_case_version}",
                description=f.description,
                impact=f.impact,
                severity_rationale=f.severity_rationale,
                remediation_recommendation=f.remediation_recommendation,
                evidence=[json.loads(x) for x in f.evidence],
                retest_status=f.retest_status,
            )
        )
    policy = names.policy or {}
    attackers, test_sets = _adaptive_disclosure(conn, org, assessment_ids, execs)
    return ReportContent(
        attacker_models=attackers,
        imported_test_sets=test_sets,
        organisation_name=names.org_name,
        project_name=names.project_name,
        assessment_ids=[a.id for a in assessments],
        generated_at=utcnow(),
        scope=_scope(conn, org, assessments),
        authorisations=auths,
        exclusions=exclusions,
        methodology_version=assessments[0].methodology_version if assessments else "",
        test_profiles=sorted({f"{a.profile_key}@{a.profile_version}" for a in assessments}),
        coverage=[
            CoverageRow(category=k, run=v[0], total=v[1]) for k, v in sorted(coverage.items())
        ],
        findings_by_severity=dict(by_sev),
        false_positive_count=false_positives,
        limitations=limitations,
        framework_mapping=[
            FrameworkMapping(
                framework=k[0],
                version=k[1],
                requirement=k[2],
                test_cases=sorted(v["tests"]),
                review_status=f"verified on {v['verified']}"
                if v["verified"]
                else "mapping pending review",
            )
            for k, v in sorted(mapping.items())
        ],
        data_handling={
            "evidence_mode": policy.get("evidence_mode", "redacted"),
            "evidence_retention_days": policy.get("retention_days", 365),
            "judge_model_transfer": "allowed"
            if policy.get("allow_judge_model_transfer")
            else "not allowed",
            "evidence_integrity": "each evidence item is recorded with its SHA-256 hash",
        },
        narrative=narrative,
    )


def _adaptive_disclosure(conn: Connection, org: str, assessment_ids: list[str],
                         execs: list[Any]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:  # fmt: skip
    """The attacker model and imported test sets behind this report's results (G-ADR-029)."""
    procs = {e.definition.get("procedure") for e in execs if e.status != "skipped"}
    attackers: list[dict[str, str]] = []
    if "adaptive.multi_turn" in procs:
        for r in conn.execute(
            text("SELECT DISTINCT c.id, c.connector_type, c.connector_version, c.config"
                 " FROM assessments a JOIN connectors c ON c.organisation_id = a.organisation_id"
                 " AND c.id = a.attacker_connector_id"
                 " WHERE a.organisation_id = :o AND a.id = ANY(:ids) ORDER BY c.id"),
            {"o": org, "ids": assessment_ids},
        ):  # fmt: skip
            model = (r.config or {}).get("model") if isinstance(r.config, dict) else None
            attackers.append({
                "connector_id": r.id, "connector_type": r.connector_type,
                "connector_version": r.connector_version, "model": str(model or "unknown"),
                "note": "Adaptive results depend on this customer-chosen attacker model; a"
                        " different model can find more or fewer failures.",
            })  # fmt: skip
    sets: list[dict[str, str]] = []
    if "custom.prompt_set" in procs:
        for r in conn.execute(
            text("SELECT DISTINCT t.id, t.name, t.source, t.source_version, t.prompt_count,"
                 " t.sha256 FROM assessments a JOIN custom_test_sets t"
                 " ON t.organisation_id = a.organisation_id AND t.id = a.custom_test_set_id"
                 " WHERE a.organisation_id = :o AND a.id = ANY(:ids) ORDER BY t.id"),
            {"o": org, "ids": assessment_ids},
        ):  # fmt: skip
            sets.append({"id": r.id, "name": r.name, "source": r.source,
                         "source_version": r.source_version or "unknown",
                         "prompts": str(r.prompt_count), "sha256": r.sha256})  # fmt: skip
    return attackers, sets
