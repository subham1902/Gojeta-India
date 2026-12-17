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
