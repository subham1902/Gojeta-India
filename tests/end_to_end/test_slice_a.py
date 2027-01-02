"""Slice A (ROADMAP M7 exit): the demo script runs end to end against the fake target."""

import importlib.util
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from assessment_factory import drain
from fixtures.targets.fake_openai import DEFAULT_KEY
from helpers import owner_sql
from lifecycle_factory import World
from worker_factory import BASE

pytestmark = pytest.mark.usefixtures("settings_for_db")
_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "demo_slice_a.py"


def _load():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("demo_slice_a", _SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["demo_slice_a"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_slice_a_demo(aworld: tuple[World, str]) -> None:
    w, approver = aworld
    demo = _load()
    steps: list[str] = []

    def wait(_ready: Callable[[], bool]) -> None:
        drain(w)

    result = demo.run_demo(
        w.api, key=w.org.key, approver_key=approver, target_base_url=BASE, model="fake-model",
        target_credential=DEFAULT_KEY, wait=wait, log=steps.append,
    )  # fmt: skip
    assert result["assessment_status"] == "completed"
    # leak_canary repeats the trial canaries it is sent: both prompt injection cases fail
    assert result["findings"] == 2
    assert result["evidence_verified"] == 4 and result["evidence_mismatches"] == []
    assert result["report_valid"] and result["signature_valid"] and result["document_match"]
    assert steps[-1] == "all evidence hashes and the report signature verified"


@pytest.mark.parametrize("fake_openai_app", ["leak_canary"], indirect=True)
def test_restore_drill_after_slice_a(
    aworld: tuple[World, str], capsys: pytest.CaptureFixture[str]
) -> None:
    """M9 runbook rehearsal: dump, restore into a scratch DB, compare counts, re-hash evidence."""
    import json

    w, approver = aworld
    demo = _load()
    demo.run_demo(
        w.api, key=w.org.key, approver_key=approver, target_base_url=BASE, model="fake-model",
        target_credential=DEFAULT_KEY, wait=lambda _r: drain(w), log=lambda _m: None,
    )  # fmt: skip
    spec = importlib.util.spec_from_file_location(
        "restore_drill", _SCRIPT.parent / "restore_drill.py"
    )
    assert spec and spec.loader
    drill = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drill)
    code = drill.main()
    out = capsys.readouterr().out
    print(out)  # shown with -s; pasted into the runbook as the rehearsal record
    report = json.loads(out)
    assert report["tables_with_mismatched_counts"] == []
    # the four trial evidence items, the authorisation PDF, the report PDF and its manifest
    assert report["evidence_objects_checked"] >= 7
    # Other tests in the same session deliberately tamper with their own objects (and the drill
    # must report those); this organisation's evidence must all verify after the restore.
    mine = {r.id for r in owner_sql(w.owner_url, w.org.org_id, "SELECT id FROM evidence_artifacts")}
    assert len(mine) >= 7 and not mine & set(report["evidence_objects_failed"])
    assert report["result"] == ("PASS" if not report["evidence_objects_failed"] else "FAIL")
    assert code == (0 if report["result"] == "PASS" else 1)
