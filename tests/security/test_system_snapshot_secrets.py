"""M5 review focus 3: a connector's credential and config never reach a configuration snapshot,
an audit row or an AI-system response (A12)."""

import json
from typing import Any

from fastapi.testclient import TestClient
from helpers import MintOrg, auth, owner_sql
from systems_helpers import SYS_SCOPES, mk_connector, mk_project

CREDENTIAL = "PLANTED-m5-connector-credential"  # low entropy on purpose (gitleaks)
BASE_URL = "https://planted-m5.example.com/v1"


def test_snapshot_never_contains_connector_config_or_credential(
    api_sys: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    api = api_sys
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    pid = mk_project(api, o.key)
    con = mk_connector(api, o.key, pid, credential=CREDENTIAL, base_url=BASE_URL)

    system_bodies: list[str] = []  # AI-system responses: neither value may appear
    all_bodies: list[str] = []  # every response: the credential may never appear

    def call(method: str, url: str, **kw: Any) -> Any:
        r = api.request(method, url, headers=h, **kw)
        assert r.status_code < 300, r.text
        all_bodies.append(r.text)
        if url.startswith("/v1/ai-systems"):
            system_bodies.append(r.text)
        return r

    r = api.post(
        "/v1/ai-systems",
        json={"project_id": pid, "name": "s", "environment": "production"},
        headers=h,
    )
    system_bodies.append(r.text)
    all_bodies.append(r.text)
    sid = r.json()["data"]["id"]
    comps = f"/v1/ai-systems/{sid}/components"
    r = api.post(comps, json={"component_type": "llm", "name": "m", "connector_id": con}, headers=h)
    assert r.status_code == 201, r.text
    system_bodies.append(r.text)
    all_bodies.append(r.text)
    cid = r.json()["data"]["id"]
    call("PATCH", f"{comps}/{cid}", json={"config": {"temperature": 0.3}})
    call("PATCH", f"{comps}/{cid}", json={"connector_id": None})
    call("PATCH", f"{comps}/{cid}", json={"connector_id": con})
    call("PATCH", f"/v1/ai-systems/{sid}", json={"description": "d"})
    call("GET", f"/v1/ai-systems/{sid}")
    call("GET", "/v1/ai-systems")
    call("GET", comps)
    versions = call("GET", f"/v1/ai-systems/{sid}/versions").json()["data"]
    for v in versions:
        call("GET", f"/v1/ai-systems/{sid}/versions/{v['version']}")
    call("DELETE", f"{comps}/{cid}")
    call("GET", f"/v1/connectors/{con}")  # returns base_url legitimately, never the credential
    assert len(versions) == 6

    snapshots = [
        json.dumps(r[0])
        for r in owner_sql(
            settings_for_db.owner_url,
            o.org_id,
            "SELECT snapshot FROM system_config_versions WHERE system_id = :s",
            s=sid,
        )
    ]
    audits = [
        r[0]
        for r in owner_sql(
            settings_for_db.owner_url,
            o.org_id,
            "SELECT coalesce(details::text, '') FROM audit_events WHERE organisation_id = :o",
            o=o.org_id,
        )
    ]
    assert len(snapshots) == 7 and audits
    for text in [*snapshots, *audits, *system_bodies]:
        assert CREDENTIAL not in text
        assert BASE_URL not in text and "planted-m5" not in text
    for text in all_bodies:
        assert CREDENTIAL not in text
    assert any(con in s for s in snapshots)  # the reference itself is kept
    assert BASE_URL in all_bodies[-1]  # the scan looks for a string that really exists
