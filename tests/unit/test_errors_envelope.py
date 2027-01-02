import logging
import re
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from gojeta.api.app import create_app
from gojeta.api.envelope import envelope
from gojeta.common.errors import ERROR_STATUS, ApiError, ErrorCode


class Body(BaseModel):
    n: int


@pytest.fixture
def app() -> FastAPI:
    a = create_app()

    @a.get("/v1/boom")
    def boom() -> None:
        raise RuntimeError("secret-in-exception")

    @a.get("/v1/api-error")
    def api_error() -> None:
        raise ApiError(ErrorCode.CONFLICT, "Already there.", {"k": "v"})

    @a.get("/v1/ok")
    def ok() -> dict[str, Any]:
        return envelope([1], next_cursor="abc")

    @a.post("/v1/body")
    def body(b: Body) -> dict[str, Any]:
        return envelope(b.model_dump())

    return a


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def test_error_status_covers_every_code() -> None:
    assert set(ERROR_STATUS) == set(ErrorCode)
    assert len(ErrorCode) == 19  # M9 added PAYLOAD_TOO_LARGE
    assert ERROR_STATUS[ErrorCode.VALIDATION_FAILED] == 422
    assert ApiError(ErrorCode.NOT_FOUND, "x").status == 404
    assert ApiError(ErrorCode.NOT_FOUND, "x").details == {}


def test_unknown_route_is_enveloped_404(client: TestClient) -> None:
    r = client.get("/v1/nope")
    assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"
    assert r.json()["meta"] == {"request_id": r.headers["X-Request-Id"]}


def test_wrong_method_is_400(client: TestClient) -> None:
    r = client.post("/v1/ok")
    assert r.status_code == 405
    assert r.json()["error"]["code"] == "BAD_REQUEST"
    assert "GET" in r.headers["Allow"]


def test_http_exception_429_maps_to_rate_limited(app: FastAPI) -> None:
    @app.get("/v1/slow")
    def slow() -> None:
        raise HTTPException(status_code=429, headers={"Retry-After": "7"})

    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.get("/v1/slow")
    assert r.status_code == 429
    assert r.json()["error"]["code"] == "RATE_LIMITED"
    assert r.headers["Retry-After"] == "7"
    assert r.headers["X-Request-Id"] == r.json()["meta"]["request_id"]


def test_unhandled_exception_is_logged_with_request_id(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.ERROR, logger="gojeta.api"):
        r = client.get("/v1/boom", headers={"X-Request-Id": "logged_req_01"})
    assert r.json()["error"]["message"] == "Internal error."
    assert "secret-in-exception" not in r.text
    recs = [x for x in caplog.records if x.levelno == logging.ERROR and x.name == "gojeta.api"]
    assert recs and "logged_req_01" in recs[0].getMessage()
    assert recs[0].exc_info is not None


def test_api_error_response(client: TestClient) -> None:
    r = client.get("/v1/api-error")
    assert r.status_code == 409
    assert r.json()["error"] == {
        "code": "CONFLICT",
        "message": "Already there.",
        "details": {"k": "v"},
    }
    assert r.headers["X-Request-Id"] == r.json()["meta"]["request_id"]


def test_success_envelope_has_next_cursor(client: TestClient) -> None:
    r = client.get("/v1/ok")
    j = r.json()
    assert j["data"] == [1]
    assert j["meta"]["next_cursor"] == "abc"
    assert j["meta"]["api_version"] == "v1"
    assert j["meta"]["request_id"] == r.headers["X-Request-Id"]
    assert re.fullmatch(r"req_[0-9a-f]{12}", j["meta"]["request_id"])


def test_validation_error_hides_input(client: TestClient) -> None:
    r = client.post("/v1/body", json={"n": "SENSITIVE-VALUE"})
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "VALIDATION_FAILED"
    assert err["details"]["errors"][0]["loc"] == ["body", "n"]
    assert set(err["details"]["errors"][0]) == {"loc", "msg"}
    assert "SENSITIVE-VALUE" not in r.text


def test_valid_incoming_request_id_is_echoed(client: TestClient) -> None:
    r = client.get("/v1/ok", headers={"X-Request-Id": "abcDEF_12345"})
    assert r.headers["X-Request-Id"] == "abcDEF_12345"
    assert r.json()["meta"]["request_id"] == "abcDEF_12345"


@pytest.mark.parametrize("bad", ["bad id!", "short", "x" * 65])
def test_invalid_incoming_request_id_is_replaced(client: TestClient, bad: str) -> None:
    rid = client.get("/v1/ok", headers={"X-Request-Id": bad}).headers["X-Request-Id"]
    assert rid.startswith("req_")


def test_unhandled_exception_is_generic_500(client: TestClient) -> None:
    r = client.get("/v1/boom", headers={"X-Request-Id": "boomreq_0001"})
    assert r.status_code == 500
    assert r.json()["error"] == {
        "code": "INTERNAL_ERROR",
        "message": "Internal error.",
        "details": {},
    }
    assert "Traceback" not in r.text and "secret-in-exception" not in r.text
    assert r.headers["X-Request-Id"] == "boomreq_0001"
    assert r.json()["meta"] == {"request_id": "boomreq_0001"}


def test_request_ids_do_not_leak_between_requests(client: TestClient) -> None:
    a = client.get("/v1/ok", headers={"X-Request-Id": "first_req_01"}).json()["meta"]["request_id"]
    b = client.get("/v1/ok").json()["meta"]["request_id"]
    assert a == "first_req_01" and b != a
