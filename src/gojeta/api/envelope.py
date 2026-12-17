"""Response envelope, request-id middleware and error handlers."""

import re
from contextvars import ContextVar
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gojeta.common.errors import ApiError, ErrorCode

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


def error_body(code: ErrorCode, message: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "error": {"code": code.value, "message": message, "details": details or {}},
        "meta": {"request_id": current_request_id()},
    }


def _error_response(status: int, code: ErrorCode, message: str, details: dict[str, Any] | None = None) -> JSONResponse:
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
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"x-request-id"]
                headers.append((b"x-request-id", rid.encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            if started:
                raise
            response = _error_response(500, ErrorCode.INTERNAL_ERROR, "Internal error.")
            await response(scope, receive, send)
        finally:
            request_id_var.reset(token)


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
        return _error_response(exc.status, exc.code, exc.message, exc.details)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [{"loc": list(e["loc"]), "msg": str(e["msg"])} for e in exc.errors()]
        return _error_response(422, ErrorCode.VALIDATION_FAILED, "Request validation failed.", {"errors": errors})

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        if exc.status_code == 404:
            return _error_response(404, ErrorCode.NOT_FOUND, "Resource not found.")
        if exc.status_code == 405:
            return _error_response(405, ErrorCode.BAD_REQUEST, "Method not allowed.")
        code = ErrorCode.INTERNAL_ERROR if exc.status_code >= 500 else ErrorCode.BAD_REQUEST
        return _error_response(exc.status_code, code, "Request could not be processed.")

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        return _error_response(500, ErrorCode.INTERNAL_ERROR, "Internal error.")
