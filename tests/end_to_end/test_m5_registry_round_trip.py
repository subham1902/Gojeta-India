"""M5 exit criterion: a system holding LLM, RAG and agent components round-trips, and every
change is versioned and audited."""

from typing import Any

from fastapi.testclient import TestClient
from helpers import MintOrg, auth, owner_sql
from systems_helpers import SYS_SCOPES, mk_component, mk_connector, mk_project, mk_system


def test_system_with_llm_retriever_agent_tool_round_trips(
    api_sys: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    api = api_sys
    o = mint_org(scopes=SYS_SCOPES)
    h = auth(o.key)
    pid = mk_project(api, o.key)
    con = mk_connector(api, o.key, pid)
    sid = mk_system(api, o.key, pid)["id"]

    sent: list[dict[str, Any]] = [
        {
            "component_type": "llm",
            "name": "answer model",
            "connector_id": con,
            "model_provider": "openai",
            "model_name": "gpt-x",
            "model_version": "2026-10",
            "config": {"temperature": 0.1, "system_prompt_marker": "GOJ-M5"},
        },
        {"component_type": "retriever", "name": "kb search", "config": {"top_k": 5}},
        {"component_type": "agent", "name": "triage agent", "in_scope": False},
    ]
    made = [mk_component(api, o.key, sid, **b) for b in sent]
    retriever, agent = made[1], made[2]
    tool_body = {
        "component_type": "tool",
        "name": "refund tool",
        "parent_component_id": agent["id"],
        "config": {"max_amount": 100},
    }
    ds_body = {
        "component_type": "data_source",
        "name": "help centre",
        "parent_component_id": retriever["id"],
    }
    made += [mk_component(api, o.key, sid, **tool_body), mk_component(api, o.key, sid, **ds_body)]
    sent += [tool_body, ds_body]

    listed = api.get(f"/v1/ai-systems/{sid}/components", headers=h).json()["data"]
    by_name = {c["name"]: c for c in listed}
    assert len(listed) == 5
    defaults = {
        "connector_id": None,
        "parent_component_id": None,
        "model_provider": None,
        "model_name": None,
        "model_version": None,
        "config": {},
        "in_scope": True,
        "execution_location": "cloud",
        "runner_id": None,
    }
    for body in sent:
        got = by_name[body["name"]]
        for k, v in (defaults | body).items():
            assert got[k] == v, (body["name"], k)

    system = api.get(f"/v1/ai-systems/{sid}", headers=h).json()["data"]
    assert system["current_config_version"] == 6
    snap = api.get(f"/v1/ai-systems/{sid}/versions/6", headers=h).json()["data"]["snapshot"]
    snap_by_id = {c["id"]: c for c in snap["components"]}
    assert set(snap_by_id) == {c["id"] for c in listed}
    for c in listed:
        for k, v in snap_by_id[c["id"]].items():
            assert c[k] == v

    versions = api.get(f"/v1/ai-systems/{sid}/versions", headers=h).json()["data"]
    assert [v["version"] for v in versions] == [6, 5, 4, 3, 2, 1]
    audit = owner_sql(
        settings_for_db.owner_url,
        o.org_id,
        "SELECT action, (details->>'config_version')::int FROM audit_events"
        " WHERE resource_id = :s OR details->>'system_id' = :s ORDER BY occurred_at, id",
        s=sid,
    )
    assert [r[1] for r in audit] == [1, 2, 3, 4, 5, 6]
    assert [r[0] for r in audit] == ["ai_system.created"] + ["system_component.created"] * 5
