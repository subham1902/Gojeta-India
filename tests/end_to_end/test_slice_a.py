"""Slice A (ROADMAP M7 exit): the demo script runs end to end against the fake target."""

import importlib.util
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from assessment_factory import drain
from fixtures.targets.fake_openai import DEFAULT_KEY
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
