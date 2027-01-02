"""OIDC authorisation code + PKCE client (ROADMAP M8, G-ADR-028 §3).

The issuer is Gojeta's own configured identity provider, never a customer URL, so this client
uses ``TrustedHttpClient`` (TLS verified, no redirects). Tests give it an in-process fake
issuer as its transport.
"""

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import jwt

from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.net import TrustedHttpClient, TrustedHttpError

__all__ = ["IdTokenClaims", "OidcClient", "OidcConfig", "pkce_pair"]

_CACHE_S = 600
_LEEWAY_S = 60


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    client_id: str
    client_secret: str | None
    redirect_uri: str
    mfa_acr: str | None = None


@dataclass(frozen=True)
class IdTokenClaims:
    issuer: str
    subject: str
    email: str
    email_verified: bool
    name: str
    amr: tuple[str, ...]
    acr: str | None

    def mfa(self, mfa_acr: str | None) -> bool:
        return "mfa" in self.amr or (mfa_acr is not None and self.acr == mfa_acr)


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge.rstrip(b"=").decode()


def _fail(msg: str) -> ApiError:
    return ApiError(ErrorCode.AUTHENTICATION_REQUIRED, msg)


class OidcClient:
    def __init__(self, config: OidcConfig, http: TrustedHttpClient) -> None:
        self.config = config
        self.http = http
        self._discovery: tuple[float, dict[str, Any]] | None = None
        self._jwks: tuple[float, jwt.PyJWKSet] | None = None

    def _get_json(self, url: str) -> dict[str, Any]:
        try:
            data = self.http.get_json(url)
        except TrustedHttpError as e:
            raise ApiError(ErrorCode.SERVICE_UNAVAILABLE, "Identity provider unavailable.") from e
        if not isinstance(data, dict):
            raise ApiError(ErrorCode.SERVICE_UNAVAILABLE, "Identity provider unavailable.")
        return data

    def discovery(self) -> dict[str, Any]:
        now = time.monotonic()
        if self._discovery is None or now - self._discovery[0] > _CACHE_S:
            doc = self._get_json(
                self.config.issuer.rstrip("/") + "/.well-known/openid-configuration"
            )
            if doc.get("issuer") != self.config.issuer:
                raise ApiError(ErrorCode.SERVICE_UNAVAILABLE, "Identity provider misconfigured.")
            self._discovery = (now, doc)
        return self._discovery[1]

    def _keys(self, refresh: bool = False) -> jwt.PyJWKSet:
        now = time.monotonic()
        if refresh or self._jwks is None or now - self._jwks[0] > _CACHE_S:
            self._jwks = (now, jwt.PyJWKSet.from_dict(self._get_json(self.discovery()["jwks_uri"])))
        return self._jwks[1]

    def authorize_url(self, *, state: str, nonce: str, code_challenge: str) -> str:
        params = {
            "response_type": "code",
            "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri,
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        return f"{self.discovery()['authorization_endpoint']}?{urlencode(params)}"

    def exchange(self, code: str, verifier: str) -> str:
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.config.redirect_uri,
            "client_id": self.config.client_id,
            "code_verifier": verifier,
        }
        if self.config.client_secret:
            data["client_secret"] = self.config.client_secret
        try:
            status, body = self.http.post_form(self.discovery()["token_endpoint"], data)
        except TrustedHttpError as e:
            raise ApiError(ErrorCode.SERVICE_UNAVAILABLE, "Identity provider unavailable.") from e
        if status != 200 or not isinstance(body, dict):
            raise _fail("Sign-in failed.")
        token = body.get("id_token")
        if not isinstance(token, str):
            raise _fail("Sign-in failed.")
        return token

    def verify(self, id_token: str, nonce: str) -> IdTokenClaims:
        try:
            kid = jwt.get_unverified_header(id_token).get("kid")
            keys = self._keys()
            key = next((k for k in keys.keys if k.key_id == kid), None)
            if key is None:
                keys = self._keys(refresh=True)
                key = next((k for k in keys.keys if k.key_id == kid), None)
            if key is None:
                raise _fail("Sign-in failed.")
            claims = jwt.decode(
                id_token,
                key=key,
                algorithms=["RS256", "ES256", "PS256", "EdDSA"],
                audience=self.config.client_id,
                issuer=self.config.issuer,
                leeway=_LEEWAY_S,
                options={"require": ["exp", "iat", "sub", "aud", "iss"]},
            )
        except jwt.PyJWTError as e:
            raise _fail("Sign-in failed.") from e
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise _fail("Sign-in failed.")
        amr = claims.get("amr") or []
        return IdTokenClaims(
            issuer=claims["iss"],
            subject=str(claims["sub"]),
            email=str(claims.get("email", "")),
            email_verified=claims.get("email_verified") is True,
            name=str(claims.get("name", ""))[:200],
            amr=tuple(str(a) for a in amr) if isinstance(amr, list) else (),
            acr=str(claims["acr"]) if "acr" in claims else None,
        )
