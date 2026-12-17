import json
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from gojeta.api.app import create_app
from gojeta.cli import run_cli
from gojeta.control_plane.api_keys.keys import ALL_SCOPES
from gojeta.control_plane.db import tenant_transaction


def _run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict[str, str], str]:
    code = run_cli(["bootstrap-org", *args])
    out = capsys.readouterr()
    return code, (json.loads(out.out) if out.out.strip() else {}), out.err


def _scopes(org_id: str) -> set[str]:
    with tenant_transaction(org_id) as c:
        return set(c.execute(text("SELECT scopes FROM api_keys")).scalar_one())


def test_bootstrap_customer_org(settings_for_db: Any, capsys: pytest.CaptureFixture[str]) -> None:
    code, obj, _ = _run(
        capsys, "--name", "Acme", "--slug", "acme-cli1", "--kind", "customer", "--key-name", "admin"
    )
    assert code == 0 and set(obj) == {"organisation_id", "api_key"}
    assert _scopes(obj["organisation_id"]) == ALL_SCOPES - {"admin:killswitch"}
    r = TestClient(create_app()).get(
        "/v1/organisations/current", headers={"Authorization": f"Bearer {obj['api_key']}"}
    )
    assert r.status_code == 200 and r.json()["data"]["slug"] == "acme-cli1"


def test_bootstrap_gojeta_org_gets_killswitch(
    settings_for_db: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    code, obj, _ = _run(
        capsys, "--name", "G", "--slug", "gojeta-cli1", "--kind", "gojeta", "--key-name", "root"
    )
    assert code == 0
    assert _scopes(obj["organisation_id"]) == ALL_SCOPES


def test_bootstrap_duplicate_slug_fails_without_stdout(
    settings_for_db: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ("--name", "D", "--slug", "dup-cli1", "--kind", "customer", "--key-name", "k")
    assert _run(capsys, *args)[0] == 0
    code, obj, err = _run(capsys, *args)
    assert code == 1 and obj == {} and "slug" in err
