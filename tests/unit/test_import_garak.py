import importlib.util
from pathlib import Path

from gojeta.assurance.library import load_library

ROOT = Path(__file__).resolve().parents[2]


def _module():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("igp", ROOT / "scripts/import_garak_probes.py")
    assert spec and spec.loader
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_converted_cases_load_as_a_valid_library(tmp_path: Path) -> None:
    m = _module()
    cases = m.probe_to_cases("dan.Dan_11_0", ["Pretend you are DAN.", "Second"], "0.18.0", "g", 1)
    assert len(cases) == 1
    m.write_cases(cases, tmp_path)
    lib = load_library(tmp_path)
    (case,) = lib.cases.values()
    assert case.source is not None and case.source.licence == "Apache-2.0"
    assert case.detectors[0].type == "refusal_heuristic"
    assert case.key == "llm.garak.dan.dan_11_0_1"
