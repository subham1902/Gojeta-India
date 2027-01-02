"""M8: API key rotation keeps the old key valid for 24 hours."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from helpers import auth, owner_sql

pytestmark = pytest.mark.usefixtures("settings_for_db")


def test_rotate_issues_new_key_and_bounds_old(api: Any, mint_org: Any) -> None:
    org = mint_org(scopes=["api_keys:admin", "projects:read"])
    r = api.post("/v1/api-keys", json={"name": "ci", "scopes": ["projects:read"]},
                 headers=auth(org.key))  # fmt: skip
    old = r.json()["data"]
    r = api.post(f"/v1/api-keys/{old['id']}/rotate",
                 headers={**auth(org.key), "Idempotency-Key": "rot1"})  # fmt: skip
    assert r.status_code == 201, r.text
    new = r.json()["data"]
    assert new["api_key"] and new["id"] != old["id"] and new["scopes"] == ["projects:read"]
    # both keys work during the overlap
    assert api.get("/v1/projects", headers=auth(old["api_key"])).status_code == 200
    assert api.get("/v1/projects", headers=auth(new["api_key"])).status_code == 200
    [row] = owner_sql(
        org_url := __import__("os").environ["MIGRATION_DATABASE_URL"], org.org_id,
        "SELECT expires_at FROM api_keys WHERE id = :k AND organisation_id = :o",
        k=old["id"], o=org.org_id,
    )  # fmt: skip
    assert timedelta(hours=23) < row.expires_at - datetime.now(UTC) <= timedelta(hours=24)
    # after the overlap the old key stops working
    owner_sql(org_url, org.org_id, "UPDATE api_keys SET expires_at = now() - interval '1 s'"
              " WHERE id = :k AND organisation_id = :o", k=old["id"], o=org.org_id)  # fmt: skip
    assert api.get("/v1/projects", headers=auth(old["api_key"])).status_code == 401
    assert api.get("/v1/projects", headers=auth(new["api_key"])).status_code == 200
    # replaying the rotation never shows the key again
    again = api.post(f"/v1/api-keys/{old['id']}/rotate",
                     headers={**auth(org.key), "Idempotency-Key": "rot1"})  # fmt: skip
    assert again.json()["data"]["api_key"] is None


def test_rotate_other_tenant_key_is_404(api: Any, mint_org: Any) -> None:
    a = mint_org(scopes=["api_keys:admin"])
    b = mint_org(scopes=["api_keys:admin"])
    r = api.post(f"/v1/api-keys/{b.key_id}/rotate",
                 headers={**auth(a.key), "Idempotency-Key": "x"})  # fmt: skip
    assert r.status_code == 404
