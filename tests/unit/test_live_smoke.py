"""The keyless live probe (`scripts/live_smoke.py`): classification on recorded-shape responses,
an offline run against the fake target, and proof that pytest never collects or runs it."""

import asyncio
import importlib.util
import json
import socket
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest
from fixtures.targets.fake_anthropic import make_app

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "live_smoke.py"
ENVELOPE = json.dumps(
    {
        "type": "error",
        "error": {"type": "authentication_error", "message": "x-api-key header is required"},
        "request_id": "req_011",
    }
).encode()


def load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("live_smoke_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def smoke() -> ModuleType:
    return load_script()


def test_keyless_probe_classification(smoke: Any) -> None:
    ok = smoke.classify_keyless_probe(401, {"request-id": "req_011"}, ENVELOPE)
    assert ok.wire_ok and ok.request_id_present and ok.error_type == "authentication_error"
    assert not ok.passed  # the connector mapping is still required
    assert smoke.ProbeResult(**{**ok.__dict__, "mapped_error": "ConnectorAuthError"}).passed
    assert not smoke.ProbeResult(**{**ok.__dict__, "mapped_error": "ConnectorError"}).passed

    other_type = ENVELOPE.replace(b"authentication_error", b"permission_error")
    failing = [
        (200, {}, b'{"type": "model", "id": "claude-opus-5-5"}'),
        (403, {}, other_type),
        (401, {}, b"<html>Unauthorized</html>"),
        (401, {}, other_type),
        (401, {}, b'{"type": "error", "error": {"type": "Bad Type!"}}'),
        (401, {}, b'{"error": {"type": "authentication_error"}}'),
    ]
    for status, headers, body in failing:
        result = smoke.classify_keyless_probe(status, headers, body)
        assert not result.wire_ok, (status, body)
        assert not smoke.ProbeResult(
            **{**result.__dict__, "mapped_error": "ConnectorAuthError"}
        ).passed
    assert not smoke.ProbeResult.unreachable("ConnectorTimeout").passed  # a timeout


def test_classification_never_keeps_the_body(smoke: Any) -> None:
    body = json.dumps(
        {"type": "error", "error": {"type": "authentication_error", "message": "SECRET-ish"}}
    ).encode()
    result = smoke.classify_keyless_probe(401, {}, body)
    assert "SECRET-ish" not in json.dumps(result.to_json())
    assert set(result.to_json()) == {
        "reachable",
        "tls_ok",
        "status_code",
        "error_type",
        "request_id_present",
        "mapped_error",
        "latency_ms",
        "passed",
    }


def test_probe_passes_offline_against_the_fake_target_without_a_key(smoke: Any) -> None:
    app = make_app()

    async def resolver(host: str, port: int) -> list[str]:
        assert host == "fake-anthropic.test"
        return ["203.0.113.10"]

    result = asyncio.run(
        smoke.run_probe(
            "https://fake-anthropic.test",
            "fake-claude",
            transport=httpx.ASGITransport(app=app),
            resolver=resolver,
        )
    )
    assert result.passed, result
    assert result.request_id_present and result.latency_ms is not None
    method, path, headers, _ = app.state.requests[0]
    assert (method, path) == ("GET", "/v1/models/fake-claude")
    assert "x-api-key" not in headers  # no credential is sent
    assert headers["anthropic-version"] == "2023-06-01"


def test_probe_fails_when_the_target_is_refused(smoke: Any) -> None:
    result = asyncio.run(smoke.run_probe("https://127.0.0.1", "fake-claude"))
    assert not result.passed
    assert result.mapped_error == "TargetNotAllowed" and not result.reachable


def test_script_takes_no_key_option_and_reads_no_key_env() -> None:
    text = SCRIPT.read_text()
    assert "--api-key" not in text and "--key" not in text
    assert "os.environ" not in text and "getenv" not in text and "import os" not in text
    assert "NOT FOR CI" in text


def test_live_smoke_script_is_not_collected(monkeypatch: pytest.MonkeyPatch) -> None:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert config["tool"]["pytest"]["ini_options"]["testpaths"] == ["tests"]
    assert not SCRIPT.resolve().is_relative_to(ROOT / "tests")
    assert not SCRIPT.name.startswith("test_") and not SCRIPT.stem.endswith("_test")

    def no_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("network access during import")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(socket.socket, "connect", no_network)
    module = load_script()  # importing has no side effects and needs no network
    assert callable(module.main)
