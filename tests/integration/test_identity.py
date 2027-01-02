"""M8 identity: OIDC sign-in through a fake issuer, sessions, CSRF, MFA, memberships,
operator grants."""

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from helpers import auth, owner_sql
from identity_factory import IWorld, csrf

pytestmark = pytest.mark.usefixtures("settings_for_db")


def _me(c: Any) -> dict[str, Any]:
    r = c.get("/v1/auth/me")
    assert r.status_code == 200, r.text
    return r.json()["data"]  # type: ignore[no-any-return]


def test_invited_user_signs_in_and_gets_a_session(iworld: IWorld) -> None:
    iworld.invite("asha@example.com", "assessor")
    c = iworld.login("Asha@Example.com")
    me = _me(c)
    assert me["active_organisation_id"] == iworld.org.org_id and me["mfa"] is True
    assert [o["role"] for o in me["organisations"]] == ["assessor"]
    assert c.cookies.get("gj_session")
    assert c.get("/v1/projects").status_code == 200


def test_callback_sets_httponly_lax_session_cookie(iworld: IWorld) -> None:
    iworld.invite("c@example.com", "viewer")
    c = iworld.client()
    r = c.get("/v1/auth/login?return_to=/findings")
    q = iworld.issuer.remember(r.headers["location"])
    assert q["code_challenge_method"] == "S256" and q["scope"] == "openid email profile"
    iworld.issuer.issue_next(sub="s-c", email="c@example.com", email_verified=True, amr=["pwd"])
    r = c.get(f"/v1/auth/callback?code={iworld.issuer.code_for(q)}&state={q['state']}")
    assert r.status_code == 302 and r.headers["location"] == "http://web.test/findings"
    cookies = r.headers.get_list("set-cookie")
    sess = next(x for x in cookies if x.startswith("gj_session="))
    assert "HttpOnly" in sess and "SameSite=lax" in sess and "Max-Age=28800" in sess
    token = next(x for x in cookies if x.startswith("gj_csrf="))
    assert "HttpOnly" not in token


def test_open_redirect_is_refused(iworld: IWorld) -> None:
    iworld.invite("d@example.com", "viewer")
    c = iworld.client()
    r = c.get("/v1/auth/login?return_to=//evil.example/x")
    q = iworld.issuer.remember(r.headers["location"])
    iworld.issuer.issue_next(sub="s-d", email="d@example.com", email_verified=True)
    r = c.get(f"/v1/auth/callback?code={iworld.issuer.code_for(q)}&state={q['state']}")
    assert r.headers["location"] == "http://web.test/"


def test_uninvited_or_unverified_people_get_no_account(iworld: IWorld) -> None:
    c = iworld.client()
    r = c.get("/v1/auth/login")
    q = iworld.issuer.remember(r.headers["location"])
    iworld.issuer.issue_next(sub="s-x", email="nobody@example.com", email_verified=True)
    r = c.get(f"/v1/auth/callback?code={iworld.issuer.code_for(q)}&state={q['state']}")
    assert r.status_code == 403
    iworld.invite("unv@example.com", "viewer")
    r = c.get("/v1/auth/login")
    q = iworld.issuer.remember(r.headers["location"])
    iworld.issuer.issue_next(sub="s-u", email="unv@example.com", email_verified=False)
    r = c.get(f"/v1/auth/callback?code={iworld.issuer.code_for(q)}&state={q['state']}")
    assert r.status_code == 403


@pytest.mark.parametrize("tamper", ["state", "replay", "nonce", "audience", "expired"])
def test_callback_rejects_tampering(iworld: IWorld, tamper: str) -> None:
    iworld.invite("t@example.com", "viewer")
    c = iworld.client()
    r = c.get("/v1/auth/login")
    q = iworld.issuer.remember(r.headers["location"])
    iworld.issuer.issue_next(sub="s-t", email="t@example.com", email_verified=True)
    over: dict[str, Any] = {}
    if tamper == "nonce":
        over["nonce"] = "other"
    if tamper == "audience":
        over["aud"] = "someone-else"
    if tamper == "expired":
        over["exp"] = int(datetime.now(UTC).timestamp()) - 3600
    code = iworld.issuer.code_for(q, **over)
    state = "forged" if tamper == "state" else q["state"]
    if tamper == "replay":
        assert c.get(f"/v1/auth/callback?code={code}&state={state}").status_code == 302
        code = iworld.issuer.code_for(q)
    r = c.get(f"/v1/auth/callback?code={code}&state={state}")
    assert r.status_code == 401, r.text


def test_session_writes_need_csrf_and_scope(iworld: IWorld) -> None:
    iworld.invite("v@example.com", "viewer")
    iworld.invite("l@example.com", "org_admin")
    viewer = iworld.login("v@example.com", mfa=False)
    body = {"name": "p", "engagement_type": "red_team"}
    r = viewer.post("/v1/projects", json=body, headers=csrf(viewer))
    assert r.status_code == 403 and r.json()["error"]["code"] == "INSUFFICIENT_SCOPE"
    lead = iworld.login("l@example.com")
    r = lead.post("/v1/projects", json=body, headers={"Idempotency-Key": "no-csrf"})
    assert r.status_code == 403 and "CSRF" in r.json()["error"]["message"]
    bad = {**csrf(lead), "X-CSRF-Token": "wrong"}
    assert lead.post("/v1/projects", json=body, headers=bad).status_code == 403
    r = lead.post("/v1/projects", json=body, headers=csrf(lead))
    assert r.status_code == 201, r.text
    [row] = owner_sql(
        _owner(iworld), iworld.org.org_id,
        "SELECT actor_type, actor_id FROM audit_events WHERE resource_id = :p", p=r.json()["data"]["id"],
    )  # fmt: skip
    assert row.actor_type == "user" and row.actor_id.startswith("usr_")


def _owner(iworld: IWorld) -> str:
    import os

    return os.environ["MIGRATION_DATABASE_URL"]


def test_mfa_required_for_privileged_roles(iworld: IWorld) -> None:
    iworld.invite("lead@example.com", "lead_assessor")
    iworld.invite("view@example.com", "viewer")
    lead = iworld.login("lead@example.com", mfa=False)
    r = lead.get("/v1/projects")
    assert r.status_code == 403 and r.json()["error"]["code"] == "MFA_REQUIRED"
    assert iworld.login("view@example.com", mfa=False).get("/v1/projects").status_code == 200
    assert iworld.login("lead@example.com", mfa=True).get("/v1/projects").status_code == 200


def _age_session(iworld: IWorld, c: Any, **delta: Any) -> None:
    import hashlib

    key = "session:" + hashlib.sha256(c.cookies.get("gj_session").encode()).hexdigest()
    s = json.loads(iworld.redis.get(key))
    for field, d in delta.items():
        s[field] = (datetime.fromisoformat(s[field]) - d).isoformat()
    iworld.redis.set(key, json.dumps(s), keepttl=True)


def test_idle_and_absolute_expiry(iworld: IWorld) -> None:
    iworld.invite("i@example.com", "viewer")
    c = iworld.login("i@example.com")
    _age_session(iworld, c, last_seen=timedelta(minutes=31))
    assert c.get("/v1/projects").status_code == 401
    c = iworld.login("i@example.com")
    _age_session(iworld, c, last_seen=timedelta(minutes=10))
    assert c.get("/v1/projects").status_code == 200  # activity within 30 min keeps it alive
    _age_session(iworld, c, created_at=timedelta(hours=8, minutes=1))
    assert c.get("/v1/projects").status_code == 401


def test_logout_ends_the_session(iworld: IWorld) -> None:
    iworld.invite("o@example.com", "viewer")
    c = iworld.login("o@example.com")
    assert c.post("/v1/auth/logout").status_code == 403  # no CSRF token
    assert c.post("/v1/auth/logout", headers=csrf(c)).status_code == 204
    assert c.get("/v1/projects").status_code == 401


def test_removing_a_membership_takes_effect_immediately(iworld: IWorld) -> None:
    m = iworld.invite("rm@example.com", "viewer")
    c = iworld.login("rm@example.com")
    assert c.get("/v1/projects").status_code == 200
    admin = iworld.client()
    r = admin.post(f"/v1/memberships/{m['id']}/remove",
                   headers={**auth(iworld.org.key), "Idempotency-Key": "rm1"})  # fmt: skip
    assert r.status_code == 200, r.text
    assert c.get("/v1/projects").status_code == 401


def test_role_change_applies_on_next_request(iworld: IWorld) -> None:
    m = iworld.invite("rc@example.com", "viewer")
    c = iworld.login("rc@example.com")
    body = {"name": "p", "engagement_type": "red_team"}
    assert c.post("/v1/projects", json=body, headers=csrf(c)).status_code == 403
    r = iworld.client().patch(f"/v1/memberships/{m['id']}", json={"role": "org_admin"},
                              headers={**auth(iworld.org.key), "Idempotency-Key": "rc1"})  # fmt: skip
    assert r.status_code == 200
    assert c.post("/v1/projects", json=body, headers=csrf(c)).status_code == 201


def test_operator_role_only_in_gojeta_orgs(iworld: IWorld) -> None:
    r = iworld.client().post(
        "/v1/memberships", json={"email": "op@example.com", "role": "operator"},
        headers={**auth(iworld.org.key), "Idempotency-Key": "op1"},
    )  # fmt: skip
    assert r.status_code == 422


def _operator(iworld: IWorld, mint_org: Any) -> tuple[Any, str]:
    gojeta = mint_org(kind="gojeta", scopes=["members:admin", "projects:read"])
    op = iworld.invite("ops@gojeta.example", "operator", org=gojeta)
    return iworld.login("ops@gojeta.example"), op["user_id"]


def _grant(iworld: IWorld, user_id: str, days: int = 3) -> dict[str, Any]:
    exp = (datetime.now(UTC) + timedelta(days=days)).isoformat()
    r = iworld.client().post(
        "/v1/operator-grants",
        json={"operator_user_id": user_id, "reason": "engagement support", "expires_at": exp},
        headers={**auth(iworld.org.key), "Idempotency-Key": f"g{user_id}{days}"},
    )  # fmt: skip
    assert r.status_code == 201, r.text
    return r.json()["data"]  # type: ignore[no-any-return]


def test_operator_needs_a_grant_and_is_audited(iworld: IWorld, mint_org: Any) -> None:
    op, uid = _operator(iworld, mint_org)
    target = {"organisation_id": iworld.org.org_id}
    assert op.post("/v1/auth/switch-org", json=target, headers=csrf(op)).status_code == 404
    _grant(iworld, uid)
    assert iworld.org.org_id in {o["organisation_id"] for o in _me(op)["organisations"]}
    r = op.post("/v1/auth/switch-org", json=target, headers=csrf(op))
    assert r.status_code == 200, r.text
    pr = iworld.client().post(
        "/v1/projects", json={"name": "p", "engagement_type": "red_team"},
        headers={**auth(iworld.org.key), "Idempotency-Key": "op-p"},
    ).json()["data"]  # fmt: skip
    r = op.post("/v1/ai-systems", json={"project_id": pr["id"], "name": "bot",
                                        "environment": "staging"}, headers=csrf(op))  # fmt: skip
    assert r.status_code == 201, r.text
    [row] = owner_sql(
        _owner(iworld), iworld.org.org_id,
        "SELECT actor_type, actor_id FROM audit_events WHERE resource_id = :p", p=r.json()["data"]["id"],
    )  # fmt: skip
    assert row.actor_type == "operator" and row.actor_id == uid
    # operators act with lead_assessor scopes: no member administration
    assert op.get("/v1/memberships").status_code == 403


def test_operator_grant_expiry_and_revocation(iworld: IWorld, mint_org: Any) -> None:
    op, uid = _operator(iworld, mint_org)
    g = _grant(iworld, uid)
    target = {"organisation_id": iworld.org.org_id}
    assert op.post("/v1/auth/switch-org", json=target, headers=csrf(op)).status_code == 200
    assert op.get("/v1/projects").status_code == 200
    r = iworld.client().post(f"/v1/operator-grants/{g['id']}/revoke",
                             headers={**auth(iworld.org.key), "Idempotency-Key": "rv"})  # fmt: skip
    assert r.status_code == 200
    assert op.get("/v1/projects").status_code == 401
    g2 = _grant(iworld, uid, days=2)
    owner_sql(
        _owner(iworld), iworld.org.org_id,
        "UPDATE operator_access_grants SET created_at = now() - interval '3 days',"
        " expires_at = now() - interval '1 minute' WHERE id = :g", g=g2["id"],
    )  # fmt: skip
    assert op.post("/v1/auth/switch-org", json=target, headers=csrf(op)).status_code == 404


def test_grant_window_is_capped_at_30_days(iworld: IWorld, mint_org: Any) -> None:
    _, uid = _operator(iworld, mint_org)
    exp = (datetime.now(UTC) + timedelta(days=31)).isoformat()
    r = iworld.client().post(
        "/v1/operator-grants",
        json={"operator_user_id": uid, "reason": "too long", "expires_at": exp},
        headers={**auth(iworld.org.key), "Idempotency-Key": "long"},
    )  # fmt: skip
    assert r.status_code == 422


def test_memberships_are_tenant_scoped(iworld: IWorld, mint_org: Any) -> None:
    m = iworld.invite("ts@example.com", "viewer")
    other = mint_org(scopes=["members:admin"])
    r = iworld.client().patch(f"/v1/memberships/{m['id']}", json={"role": "org_admin"},
                              headers={**auth(other.key), "Idempotency-Key": "x1"})  # fmt: skip
    assert r.status_code == 404
    listed = iworld.client().get("/v1/memberships", headers=auth(other.key)).json()["data"]
    assert listed == []
