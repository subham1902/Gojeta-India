"""In-process fake OIDC issuer (M8 tests). Never a real identity provider.

`FakeIssuer.transport` plugs into `TrustedHttpClient`. The next ID token's claims are set with
`issue_next(...)`; the token endpoint checks the PKCE verifier against the challenge the login
redirect carried.
"""

import base64
import hashlib
import json
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "https://idp.example.test/realms/gojeta"
CLIENT_ID = "gojeta-web"


class FakeIssuer:
    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "test-kid-1"
        self.codes: dict[str, dict[str, Any]] = {}
        self.pending: dict[str, Any] = {}
        self.challenges: dict[str, str] = {}  # state -> code_challenge

    # ---- helpers for tests
    def issue_next(self, **claims: Any) -> None:
        self.pending = claims

    def remember(self, authorize_url: str) -> dict[str, str]:
        q = {k: v[0] for k, v in parse_qs(urlsplit(authorize_url).query).items()}
        self.challenges[q["state"]] = q["code_challenge"]
        return q

    def code_for(self, q: dict[str, str], **over: Any) -> str:
        code = f"code-{len(self.codes)}"
        claims = {"iss": ISSUER, "aud": CLIENT_ID, "iat": int(time.time()),
                  "exp": int(time.time()) + 300, "nonce": q["nonce"], **self.pending, **over}  # fmt: skip
        self.codes[code] = {"claims": claims, "challenge": q["code_challenge"]}
        return code

    def jwks(self) -> dict[str, Any]:
        pub = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        return {"keys": [{**pub, "kid": self.kid, "use": "sig", "alg": "RS256"}]}

    def sign(self, claims: dict[str, Any], key: Any = None) -> str:
        return jwt.encode(claims, key or self.key, algorithm="RS256", headers={"kid": self.kid})

    # ---- HTTP
    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={
                "issuer": ISSUER,
                "authorization_endpoint": f"{ISSUER}/protocol/openid-connect/auth",
                "token_endpoint": f"{ISSUER}/protocol/openid-connect/token",
                "jwks_uri": f"{ISSUER}/protocol/openid-connect/certs",
            })  # fmt: skip
        if path.endswith("/certs"):
            return httpx.Response(200, json=self.jwks())
        if path.endswith("/token"):
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            entry = self.codes.pop(form.get("code", ""), None)
            if entry is None:
                return httpx.Response(400, json={"error": "invalid_grant"})
            digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
            if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != entry["challenge"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json={"id_token": self.sign(entry["claims"]),
                                             "token_type": "Bearer"})  # fmt: skip
        return httpx.Response(404)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
