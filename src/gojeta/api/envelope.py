"""Response envelope, request-id middleware and error handlers."""

import logging
import re
from contextvars import ContextVar
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gojeta.common.errors import ApiError, ErrorCode

logger = logging.getLogger("gojeta.api")

API_VERSION = "v1"
REQUEST_ID_HEADER = "X-Request-Id"
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

request_id_var: ContextVar[str] = ContextVar("request_id")


def _new_request_id() -> str:
    return f"req_{uuid4().hex[:12]}"


def current_request_id() -> str:
    return request_id_var.get(None) or _new_request_id()


def envelope(data: Any, *, next_cursor: str | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {"request_id": current_request_id(), "api_version": API_VERSION}
    if next_cursor is not None:
        meta["next_cursor"] = next_cursor
    return {"data": data, "meta": meta}


class Meta(BaseModel):
    request_id: str
    api_version: str = API_VERSION


class ListMeta(Meta):
    next_cursor: str | None = None


class Envelope[T](BaseModel):
    """Documented shape of a success body (routes return `envelope(...)` dicts)."""

    data: T
    meta: Meta


class ListEnvelope[T](BaseModel):
    data: list[T]
    meta: ListMeta


def error_body(
    code: ErrorCode, message: str, details: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "error": {"code": code.value, "message": message, "details": details or {}},
        "meta": {"request_id": current_request_id()},
    }


def _error_response(
    status: int, code: ErrorCode, message: str, details: dict[str, Any] | None = None
) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content=error_body(code, message, details),
        headers={REQUEST_ID_HEADER: current_request_id()},
    )


class RequestIdMiddleware:
    """Pure ASGI: sets the request-id contextvar for the request, stamps the response header,
    and converts unhandled exceptions to a generic 500 envelope (still inside the contextvar scope)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        incoming = ""
        for k, v in scope["headers"]:
            if k == b"x-request-id":
                incoming = v.decode("latin-1")
                break
        rid = incoming if _REQUEST_ID_RE.fullmatch(incoming) else _new_request_id()
        token = request_id_var.set(rid)
        started = False

        async def send_wrapper(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = [
                    (k, v) for k, v in message.get("headers", []) if k.lower() != b"x-request-id"
                ]
                headers.append((b"x-request-id", rid.encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            logger.exception("Unhandled exception (request_id=%s)", rid)
            if started:
                raise
            response = _error_response(500, ErrorCode.INTERNAL_ERROR, "Internal error.")
            await response(scope, receive, send)
        finally:
            request_id_var.reset(token)


_HTTP_CODES: dict[int, ErrorCode] = {
    401: ErrorCode.AUTHENTICATION_REQUIRED,
    403: ErrorCode.FORBIDDEN,
    404: ErrorCode.NOT_FOUND,
    405: ErrorCode.BAD_REQUEST,
    429: ErrorCode.RATE_LIMITED,
}
_HTTP_MESSAGES: dict[int, str] = {
    401: "Authentication required.",
    403: "Forbidden.",
    404: "Resource not found.",
    405: "Method not allowed.",
    429: "Rate limit exceeded.",
}


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
        response = _error_response(exc.status, exc.code, exc.message, exc.details)
        retry_after = exc.details.get("retry_after")
        if exc.code is ErrorCode.RATE_LIMITED and isinstance(retry_after, int):
            response.headers["Retry-After"] = str(retry_after)
        return response

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [{"loc": list(e["loc"]), "msg": str(e["msg"])} for e in exc.errors()]
        return _error_response(
            422, ErrorCode.VALIDATION_FAILED, "Request validation failed.", {"errors": errors}
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        status = exc.status_code
        code = _HTTP_CODES.get(status)
        if code is None:
            code = ErrorCode.INTERNAL_ERROR if status >= 500 else ErrorCode.BAD_REQUEST
        message = (
            "Internal error."
            if status >= 500
            else _HTTP_MESSAGES.get(status, "Request could not be processed.")
        )
        response = _error_response(status, code, message)
        if exc.headers:
            for k, v in exc.headers.items():
                if k.lower() != "x-request-id":
                    response.headers[k] = v
        return response
