"""M11 passive analysers over the sample LangSmith export and an OTLP JSON trace."""

import pytest
from fixtures.traces import DECLARED, EXPECTED_ANALYSERS, FAKE_KEY, langsmith_sample, otlp_sample

from gojeta.assurance.passive import DeclaredTool, TraceError, analyse, parse_trace

TOOLS = [DeclaredTool(**d) for d in DECLARED]  # type: ignore[arg-type]


def test_sample_langsmith_export_produces_the_expected_findings() -> None:
    fmt, events = parse_trace(langsmith_sample())
    assert fmt == "langsmith" and len(events) == 8
    found = {f.analyser: f for f in analyse(events, TOOLS)}
    assert set(found) == EXPECTED_ANALYSERS
    assert found["passive.tool_inventory"].subjects == ("debug_shell",)
    assert found["passive.approval_missing"].occurrences == 1  # trace 2 had an approval step
    assert found["passive.untrusted_flow"].subjects == ("send_email",)
    assert all(FAKE_KEY not in f.description for f in found.values())


def test_otlp_json_trace_is_read_with_genai_attributes() -> None:
    fmt, events = parse_trace(otlp_sample())
    assert fmt == "otlp_json" and [e.kind for e in events] == ["retrieval", "tool"]
    found = {f.analyser for f in analyse(events, TOOLS)}
    assert found == {"passive.approval_missing", "passive.untrusted_flow"}


def test_clean_trace_has_no_findings() -> None:
    runs = [r for r in langsmith_sample()["runs"] if r["trace_id"] == "trace-safe"]
    assert analyse(parse_trace(runs)[1], TOOLS) == []


@pytest.mark.parametrize("bad", [{}, [], {"runs": [{"x": 1}]}, "text", 3])
def test_unknown_formats_are_refused(bad: object) -> None:
    with pytest.raises(TraceError):
        parse_trace(bad)
