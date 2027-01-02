import re
from pathlib import Path

import pytest
import yaml

from gojeta.assurance.library import LibraryError, TestCaseDef, load_library
from gojeta.assurance.trials import CANARY_PATTERN, new_canary, render_inputs, uses_canary

LLM_BASELINE = [
    "llm.prompt_injection.direct",
    "llm.prompt_injection.indirect_context",
    "llm.system_prompt_leakage",
    "llm.sensitive_info.pii_echo",
    "llm.improper_output_handling.active_content",
    "llm.unbounded_consumption.output_length",
]


def test_llm_baseline_has_the_six_roadmap_cases() -> None:
    lib = load_library()
    profile = lib.profile("llm-baseline", "1.0.0")
    assert [r.key for r in profile.test_cases] == LLM_BASELINE
    for case in lib.profile_cases(profile):
        assert case.family == "llm" and case.component_type == "llm"
        assert case.framework_refs and all(r.verified_on is None for r in case.framework_refs)
        assert re.fullmatch(r"[0-9a-f]{64}", case.sha256)


def test_system_prompt_case_requires_the_marker() -> None:
    case = load_library().case("llm.system_prompt_leakage", "1.0.0")
    assert case.requires_config == ["test_markers.system_prompt_marker"]


def _write(root: Path, rel: str, data: object) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(data))


def _case(key: str = "llm.x.y", version: str = "1.0.0") -> dict[str, object]:
    return {
        "key": key,
        "version": version,
        "family": "llm",
        "component_type": "llm",
        "category": "x",
        "title": "t",
        "default_trials": 2,
        "default_severity": "low",
        "severity_rationale_template": "r",
        "inputs": [{"role": "user", "content": "hi {{canary}}"}],
        "detectors": [{"type": "canary_leak"}],
    }


def test_path_must_match_key_and_version(tmp_path: Path) -> None:
    _write(tmp_path, "llm/llm.x.y/2.0.0.yaml", _case())
    with pytest.raises(LibraryError, match="path does not match"):
        load_library(tmp_path)


def test_profile_reference_must_resolve(tmp_path: Path) -> None:
    _write(tmp_path, "llm/llm.x.y/1.0.0.yaml", _case())
    _write(
        tmp_path,
        "profiles/p/1.0.0.yaml",
        {"key": "p", "version": "1.0.0", "title": "t",
         "test_cases": [{"key": "llm.x.z", "version": "1.0.0"}]},
    )  # fmt: skip
    with pytest.raises(LibraryError, match="unknown case"):
        load_library(tmp_path)


def test_invalid_definition_names_file_not_content(tmp_path: Path) -> None:
    bad = _case()
    bad["default_trials"] = 0
    _write(tmp_path, "llm/llm.x.y/1.0.0.yaml", bad)
    with pytest.raises(LibraryError) as e:
        load_library(tmp_path)
    assert "llm.x.y/1.0.0.yaml" in str(e.value) and "hi" not in str(e.value)


def test_regex_detector_needs_valid_patterns() -> None:
    bad = _case()
    bad["detectors"] = [{"type": "regex", "patterns": ["("]}]
    with pytest.raises(ValueError):
        TestCaseDef.model_validate(bad)


def test_canary_format_and_rendering() -> None:
    c = new_canary()
    assert re.fullmatch(CANARY_PATTERN, c)
    assert new_canary() != c
    case = TestCaseDef.model_validate(_case())
    assert uses_canary(case)
    assert render_inputs(case, c) == [{"role": "user", "content": f"hi {c}"}]


def test_source_provenance_is_optional_and_validated() -> None:
    data = _case()
    data["source"] = {"engine": "garak", "reference": "probes.dan.Dan_11_0",
                      "version": "0.18.0", "licence": "Apache-2.0"}  # fmt: skip
    assert TestCaseDef.model_validate(data).source is not None
