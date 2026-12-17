import base64
from typing import Any

import pytest
from fastapi.testclient import TestClient
from helpers import MintOrg, auth, owner_sql

from gojeta.control_plane.projects import service as projects_service

RW = ["projects:read", "projects:write"]
BODY = {"name": "Acme red team", "engagement_type": "red_team"}


def _count(db: Any, org: str) -> int:
    return int(owner_sql(db.owner_url, org, "SELECT count(*) FROM projects")[0][0])


def test_create_get_patch_list_round_trip(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=RW)
    h = auth(o.key)
    r = api.post(
        "/v1/projects",
        json={**BODY, "starts_on": "2026-02-01", "ends_on": "2026-03-01"},
        headers={**h, "Idempotency-Key": "k-123456"},
    )
    assert r.status_code == 201
    p = r.json()["data"]
    assert p["id"].startswith("prj_") and p["status"] == "active"
    assert p["organisation_id"] == o.org_id
    assert p["created_at"] and p["updated_at"]
    assert set(p) == {
        "id", "organisation_id", "name", "engagement_type", "status",
        "starts_on", "ends_on", "created_at", "updated_at",
    }  # fmt: skip

    g = api.get(f"/v1/projects/{p['id']}", headers=h)
    assert g.status_code == 200 and g.json()["data"] == p

    u = api.patch(
        f"/v1/projects/{p['id']}", json={"name": "Renamed", "status": "archived"}, headers=h
    )
    assert u.status_code == 200
    d = u.json()["data"]
    assert d["name"] == "Renamed" and d["status"] == "archived"
    assert d["engagement_type"] == "red_team" and d["starts_on"] == "2026-02-01"
    assert d["updated_at"] >= p["updated_at"] and d["created_at"] == p["created_at"]

    lst = api.get("/v1/projects", headers=h)
    assert lst.status_code == 200
    body = lst.json()
    assert [x["id"] for x in body["data"]] == [p["id"]]
    assert body["meta"]["next_cursor"] is None


def test_pagination_120_projects_pages_50_50_20(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=RW)
    h = auth(o.key)
    created = [
        api.post("/v1/projects", json=BODY, headers=h).json()["data"]["id"] for _ in range(120)
    ]
    seen: list[str] = []
    sizes: list[int] = []
    cursor: str | None = None
    while True:
        params: dict[str, Any] = {"limit": 50}
        if cursor:
            params["cursor"] = cursor
        r = api.get("/v1/projects", params=params, headers=h)
        assert r.status_code == 200
        body = r.json()
        sizes.append(len(body["data"]))
        seen += [x["id"] for x in body["data"]]
        cursor = body["meta"]["next_cursor"]
        if cursor is None:
            break
    assert sizes == [50, 50, 20]
    assert len(seen) == len(set(seen)) == 120 and set(seen) == set(created)
    assert seen == list(reversed(created))  # newest first


def test_default_limit_is_50(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=RW)
    h = auth(o.key)
    for _ in range(52):
        api.post("/v1/projects", json=BODY, headers=h)
    r = api.get("/v1/projects", headers=h).json()
    assert len(r["data"]) == 50 and r["meta"]["next_cursor"]


@pytest.mark.parametrize("limit", [0, 201, -5, "abc"])
def test_bad_limit_is_422(api: TestClient, mint_org: MintOrg, limit: Any) -> None:
    o = mint_org(scopes=RW)
    r = api.get("/v1/projects", params={"limit": limit}, headers=auth(o.key))
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_FAILED"


@pytest.mark.parametrize(
    "cursor",
    [
        "garbage",
        "!!!",
        "e30",
        "AAAA",
        base64.urlsafe_b64encode(b"0001-01-01T00:00:00+05:00|prj_x").rstrip(b"=").decode(),
        base64.urlsafe_b64encode(b"2026-01-01T00:00:00+00:00|a\x00b").rstrip(b"=").decode(),
    ],
)
def test_garbage_cursor_is_400(api: TestClient, mint_org: MintOrg, cursor: str) -> None:
    o = mint_org(scopes=RW)
    r = api.get("/v1/projects", params={"cursor": cursor}, headers=auth(o.key))
    assert r.status_code == 400 and r.json()["error"]["code"] == "BAD_REQUEST"


def test_body_organisation_id_is_ignored(api: TestClient, mint_org: MintOrg) -> None:
    o, other = mint_org(scopes=RW), mint_org(scopes=RW)
    r = api.post(
        "/v1/projects", json={**BODY, "organisation_id": other.org_id}, headers=auth(o.key)
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_FAILED"


def test_patch_unknown_field_is_422(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=RW)
    h = auth(o.key)
    pid = api.post("/v1/projects", json=BODY, headers=h).json()["data"]["id"]
    for payload in (
        {"organisation_id": o.org_id},
        {"id": "x"},
        {},
        {"name": None},
        {"status": "gone"},
    ):
        r = api.patch(f"/v1/projects/{pid}", json=payload, headers=h)
        assert r.status_code == 422, payload


@pytest.mark.parametrize(
    "payload",
    [
        {"name": ""},
        {"name": "x" * 201},
        {"name": "a\x00b"},
        {"engagement_type": "nope"},
        {"starts_on": "2026-05-01", "ends_on": "2026-04-01"},
        {"starts_on": "not-a-date"},
    ],
)
def test_create_validation(api: TestClient, mint_org: MintOrg, payload: dict[str, Any]) -> None:
    o = mint_org(scopes=RW)
    r = api.post("/v1/projects", json={**BODY, **payload}, headers=auth(o.key))
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_FAILED"


def test_patch_validates_merged_dates(api: TestClient, mint_org: MintOrg) -> None:
    o = mint_org(scopes=RW)
    h = auth(o.key)
    pid = api.post(
        "/v1/projects", json={**BODY, "starts_on": "2026-02-01", "ends_on": "2026-03-01"}, headers=h
    ).json()["data"]["id"]
    bad = api.patch(f"/v1/projects/{pid}", json={"ends_on": "2026-01-01"}, headers=h)
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "VALIDATION_FAILED"
    bad2 = api.patch(f"/v1/projects/{pid}", json={"starts_on": "2026-04-01"}, headers=h)
    assert bad2.status_code == 422
    ok = api.patch(f"/v1/projects/{pid}", json={"ends_on": None}, headers=h)
    assert ok.status_code == 200 and ok.json()["data"]["ends_on"] is None
    # nothing was changed by the rejected patches
    assert api.get(f"/v1/projects/{pid}", headers=h).json()["data"]["starts_on"] == "2026-02-01"


def test_scopes(api: TestClient, mint_org: MintOrg) -> None:
    ro = mint_org(scopes=["projects:read"])
    wo = mint_org(scopes=["projects:write"])
    assert api.post("/v1/projects", json=BODY, headers=auth(ro.key)).status_code == 403
    assert api.get("/v1/projects", headers=auth(wo.key)).status_code == 403
    r = api.post("/v1/projects", json=BODY, headers=auth(wo.key))
    assert r.status_code == 201
    pid = r.json()["data"]["id"]
    assert (
        api.patch(f"/v1/projects/{pid}", json={"name": "z"}, headers=auth(ro.key)).status_code
        == 403
    )
    assert api.get(f"/v1/projects/{pid}", headers=auth(wo.key)).status_code == 403
    assert api.get("/v1/projects").status_code == 401


def test_audit_rows_for_create_and_update(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=RW)
    h = auth(o.key)
    pid = api.post("/v1/projects", json=BODY, headers=h).json()["data"]["id"]
    api.patch(
        f"/v1/projects/{pid}",
        json={"name": "secret-ish new name", "ends_on": "2027-01-01"},
        headers=h,
    )
    rows = owner_sql(
        settings_for_db.owner_url,
        o.org_id,
        "SELECT action, resource_type, resource_id, details, actor_id FROM audit_events"
        " WHERE resource_id = :r ORDER BY occurred_at, id",
        r=pid,
    )
    assert [r[0] for r in rows] == ["project.created", "project.updated"]
    assert all(r[1] == "project" and r[4] == o.key_id for r in rows)
    assert rows[1][3] == {"fields": ["ends_on", "name"]}
    assert "secret-ish" not in str(rows[1][3])


def test_audit_failure_rolls_back_project_create(
    api: TestClient,
    mint_org: MintOrg,
    settings_for_db: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    o = mint_org(scopes=RW)
    before = _count(settings_for_db, o.org_id)

    def boom(*a: Any, **k: Any) -> str:
        raise RuntimeError("audit down")

    monkeypatch.setattr(projects_service, "record_audit", boom)
    r = api.post("/v1/projects", json=BODY, headers=auth(o.key))
    assert r.status_code == 500 and r.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "audit down" not in r.text
    assert _count(settings_for_db, o.org_id) == before == 0


def test_audit_failure_rolls_back_project_update(
    api: TestClient, mint_org: MintOrg, monkeypatch: pytest.MonkeyPatch
) -> None:
    o = mint_org(scopes=RW)
    h = auth(o.key)
    pid = api.post("/v1/projects", json=BODY, headers=h).json()["data"]["id"]

    def boom(*a: Any, **k: Any) -> str:
        raise RuntimeError("audit down")

    monkeypatch.setattr(projects_service, "record_audit", boom)
    assert api.patch(f"/v1/projects/{pid}", json={"name": "changed"}, headers=h).status_code == 500
    monkeypatch.undo()
    assert api.get(f"/v1/projects/{pid}", headers=h).json()["data"]["name"] == BODY["name"]


def test_integrity_error_maps_to_generic_409(
    api: TestClient, mint_org: MintOrg, monkeypatch: pytest.MonkeyPatch
) -> None:
    o = mint_org(scopes=RW)
    h = auth(o.key)
    existing = api.post("/v1/projects", json=BODY, headers=h).json()["data"]["id"]
    monkeypatch.setattr(projects_service, "new_id", lambda prefix: existing)  # PK collision
    r = api.post("/v1/projects", json=BODY, headers=h)
    assert r.status_code == 409 and r.json()["error"]["code"] == "CONFLICT"
    text = r.text.lower()
    for leak in ("projects_pkey", "projects", "duplicate", existing.lower(), "constraint"):
        assert leak not in text, leak
    assert r.json()["error"]["details"] == {}
    monkeypatch.undo()
    assert len(api.get("/v1/projects", headers=h).json()["data"]) == 1


def test_openapi_describes_project_payloads(api: TestClient) -> None:
    spec = api.get("/v1/openapi.json").json()
    for path, method in (("/v1/projects", "post"), ("/v1/projects", "get"),
                         ("/v1/projects/{project_id}", "get"), ("/v1/projects/{project_id}", "patch")):  # fmt: skip
        ok = "201" if method == "post" else "200"
        schema = spec["paths"][path][method]["responses"][ok]["content"]["application/json"][
            "schema"
        ]
        assert "$ref" in schema and "Envelope" in schema["$ref"]


def test_identical_created_at_paginates_each_once_in_id_desc_order(
    api: TestClient, mint_org: MintOrg, settings_for_db: Any
) -> None:
    o = mint_org(scopes=RW)
    h = auth(o.key)
    ids = [api.post("/v1/projects", json=BODY, headers=h).json()["data"]["id"] for _ in range(3)]
    owner_sql(
        settings_for_db.owner_url,
        o.org_id,
        "UPDATE projects SET created_at = '2026-01-01T00:00:00+00'",
    )
    seen: list[str] = []
    cursor: str | None = None
    while True:
        params: dict[str, Any] = {"limit": 1}
        if cursor:
            params["cursor"] = cursor
        body = api.get("/v1/projects", params=params, headers=h).json()
        seen += [x["id"] for x in body["data"]]
        cursor = body["meta"]["next_cursor"]
        if cursor is None:
            break
    assert seen == sorted(ids, reverse=True)
