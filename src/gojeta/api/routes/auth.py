"""Browser sign-in (OIDC code + PKCE, backend-for-frontend) and session management (M8)."""

import hmac
import json
import secrets
from typing import Annotated, Any

import redis
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import BaseModel, ConfigDict

from gojeta.api.deps import (
    CSRF_COOKIE,
    CSRF_HEADER,
    SESSION_COOKIE,
    get_oidc_client,
    get_redis,
    limit_unauthenticated,
)
from gojeta.api.envelope import Envelope, current_request_id, envelope
from gojeta.common.config import get_settings
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.control_plane.api_keys.service import normalise_ip
from gojeta.control_plane.identity import service
from gojeta.control_plane.identity.oidc import OidcClient, pkce_pair
from gojeta.control_plane.identity.sessions import ABSOLUTE, Session, SessionStore

router = APIRouter(prefix="/v1/auth", tags=["auth"])
RedisDep = Annotated[redis.Redis, Depends(get_redis)]
OidcDep = Annotated[OidcClient, Depends(get_oidc_client)]
_STATE_TTL = 600


def _safe_return(path: str | None) -> str:
    if not path or not path.startswith("/") or path.startswith("//") or "\\" in path:
        return "/"
    return path[:512]


@router.get(
    "/login",
    dependencies=[Depends(limit_unauthenticated)],
    status_code=302,
    response_class=RedirectResponse,
)
def login(
    oidc: OidcDep, r: RedisDep, return_to: Annotated[str | None, Query(max_length=512)] = None
) -> RedirectResponse:
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier, challenge = pkce_pair()
    r.set(
        f"oidc_state:{state}",
        json.dumps({"v": verifier, "n": nonce, "rt": _safe_return(return_to)}),
        ex=_STATE_TTL,
    )
    url = oidc.authorize_url(state=state, nonce=nonce, code_challenge=challenge)
    return RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store"})


def _set_cookies(resp: Response, sid: str, csrf: str) -> None:
    secure = get_settings().session_cookie_secure
    age = int(ABSOLUTE.total_seconds())
    resp.set_cookie(SESSION_COOKIE, sid, max_age=age, httponly=True, secure=secure,
                    samesite="lax", path="/")  # fmt: skip
    resp.set_cookie(CSRF_COOKIE, csrf, max_age=age, httponly=False, secure=secure,
                    samesite="lax", path="/")  # fmt: skip


@router.get(
    "/callback",
    dependencies=[Depends(limit_unauthenticated)],
    status_code=302,
    response_class=RedirectResponse,
)
def callback(
    request: Request,
    oidc: OidcDep,
    r: RedisDep,
    code: Annotated[str | None, Query(max_length=2048)] = None,
    state: Annotated[str | None, Query(max_length=256)] = None,
) -> RedirectResponse:
    raw = r.getdel(f"oidc_state:{state}") if state else None
    if raw is None or not code:
        raise ApiError(ErrorCode.AUTHENTICATION_REQUIRED, "Sign-in expired or invalid; try again.")
    st = json.loads(raw)
    claims = oidc.verify(oidc.exchange(code, st["v"]), st["n"])
    user_id = service.resolve_login(claims)
    orgs = service.orgs_for_user(user_id)
    if not orgs:
        raise ApiError(ErrorCode.FORBIDDEN, "Your account has no organisation yet.")
    sid, session = SessionStore(r).create(
        user_id=user_id, active_org=orgs[0].organisation_id,
        mfa=claims.mfa(oidc.config.mfa_acr), amr=list(claims.amr),
    )  # fmt: skip
    ua = request.headers.get("user-agent")
    service.audit_login(user_id, orgs[0].organisation_id, {
        "request_id": current_request_id(),
        "ip": normalise_ip(request.client.host if request.client else None),
        "user_agent": ua[:256] if ua else None,
    })  # fmt: skip
    resp = RedirectResponse(get_settings().web_base_url.rstrip("/") + st["rt"], status_code=302)
    _set_cookies(resp, sid, session.csrf)
    return resp


def _session(request: Request, r: redis.Redis, *, csrf: bool) -> tuple[str, Session]:
    sid = request.cookies.get(SESSION_COOKIE)
    s = SessionStore(r).load(sid) if sid else None
    if sid is None or s is None:
        raise ApiError(ErrorCode.AUTHENTICATION_REQUIRED, "Authentication required.")
    if csrf:
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent or not hmac.compare_digest(sent, s.csrf):
            raise ApiError(ErrorCode.FORBIDDEN, "Missing or invalid CSRF token.")
    return sid, s


@router.post("/logout", status_code=204, response_class=Response)
def logout(request: Request, r: RedisDep) -> Response:
    sid, _ = _session(request, r, csrf=True)
    SessionStore(r).delete(sid)
    resp = Response(status_code=204)
    resp.delete_cookie(SESSION_COOKIE, path="/")
    resp.delete_cookie(CSRF_COOKIE, path="/")
    return resp


class MeOut(BaseModel):
    user_id: str
    active_organisation_id: str
    mfa: bool
    organisations: list[service.OrgChoice]


@router.get("/me", response_model=Envelope[MeOut])
def me(request: Request, r: RedisDep) -> dict[str, Any]:
    _, s = _session(request, r, csrf=False)
    out = MeOut(user_id=s.user_id, active_organisation_id=s.active_org, mfa=s.mfa,
                organisations=service.orgs_for_user(s.user_id))  # fmt: skip
    return envelope(out.model_dump(mode="json"))


class SwitchOrg(BaseModel):
    model_config = ConfigDict(extra="forbid")

    organisation_id: str


class ActiveOrg(BaseModel):
    active_organisation_id: str


@router.post("/switch-org", response_model=Envelope[ActiveOrg])
def switch_org(body: SwitchOrg, request: Request, r: RedisDep) -> dict[str, Any]:
    sid, s = _session(request, r, csrf=True)
    choices = {o.organisation_id for o in service.orgs_for_user(s.user_id)}
    if body.organisation_id not in choices:
        raise ApiError(ErrorCode.NOT_FOUND, "Organisation not found.")
    s.active_org = body.organisation_id
    SessionStore(r).save(sid, s)
    return envelope({"active_organisation_id": s.active_org})
