from pathlib import Path

from gojeta.cli import render_openapi

SNAPSHOT = Path(__file__).resolve().parents[2] / "docs" / "api" / "openapi.json"

M2_PATHS = {
    "/v1/health/live",
    "/v1/health/ready",
    "/v1/organisations/current",
    "/v1/projects",
    "/v1/projects/{project_id}",
    "/v1/api-keys",
    "/v1/api-keys/{key_id}/revoke",
    "/v1/audit-events",
}


def test_openapi_matches_committed_snapshot() -> None:
    assert SNAPSHOT.exists(), (
        "docs/api/openapi.json is missing: run `python -m gojeta.cli export-openapi`"
    )
    assert SNAPSHOT.read_text() == render_openapi(), (
        "OpenAPI schema drifted from docs/api/openapi.json: "
        "run `python -m gojeta.cli export-openapi` and commit the result"
    )


def test_openapi_contains_every_m2_path() -> None:
    import json

    paths = set(json.loads(render_openapi())["paths"])
    assert M2_PATHS <= paths, f"missing: {sorted(M2_PATHS - paths)}"


M5_PATHS = {
    "/v1/ai-systems",
    "/v1/ai-systems/{system_id}",
    "/v1/ai-systems/{system_id}/components",
    "/v1/ai-systems/{system_id}/components/{component_id}",
    "/v1/ai-systems/{system_id}/versions",
    "/v1/ai-systems/{system_id}/versions/{version}",
}


def test_openapi_contains_every_m5_path() -> None:
    import json

    spec = json.loads(render_openapi())
    paths = set(spec["paths"])
    assert M5_PATHS <= paths, f"missing: {sorted(M5_PATHS - paths)}"
    ops = sum(len(spec["paths"][p]) for p in M5_PATHS)
    assert ops == 10  # A14: the registry API has 10 endpoints
    assert "delete" not in spec["paths"]["/v1/ai-systems/{system_id}"]  # D7: retire, not delete
