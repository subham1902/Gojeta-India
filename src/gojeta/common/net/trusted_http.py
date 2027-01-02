"""HTTP client for endpoints Gojeta's operators configure (the OIDC issuer), never for
customer-controlled URLs: those go through ``SafeHttpClient``. TLS is verified, redirects are
not followed, and responses are capped at 1 MiB."""

from typing import Any

import httpx

__all__ = ["TrustedHttpClient", "TrustedHttpError"]

_MAX = 1024 * 1024


class TrustedHttpError(Exception):
    pass


class TrustedHttpClient:
    def __init__(
        self, *, transport: httpx.BaseTransport | None = None, timeout: float = 10
    ) -> None:
        self._c = httpx.Client(follow_redirects=False, timeout=timeout, transport=transport)

    def _json(self, r: httpx.Response) -> Any:
        if len(r.content) > _MAX:
            raise TrustedHttpError("response too large")
        try:
            return r.json()
        except ValueError as e:
            raise TrustedHttpError("invalid JSON") from e

    def get_json(self, url: str) -> Any:
        try:
            r = self._c.get(url)
        except httpx.HTTPError as e:
            raise TrustedHttpError(type(e).__name__) from e
        if r.status_code != 200:
            raise TrustedHttpError(f"status {r.status_code}")
        return self._json(r)

    def post_form(self, url: str, data: dict[str, str]) -> tuple[int, Any]:
        try:
            r = self._c.post(url, data=data)
        except httpx.HTTPError as e:
            raise TrustedHttpError(type(e).__name__) from e
        body = (
            self._json(r)
            if r.headers.get("content-type", "").startswith("application/json")
            else None
        )
        return r.status_code, body
