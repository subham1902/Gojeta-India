"""M10 detectors: metric_threshold (recall@k), subset (citation grounding), forbidden_ids."""

from gojeta.assurance.detectors import TrialInput, TrialOutput, detect
from gojeta.assurance.library import DetectorSpec


def _out(**kw: object) -> TrialOutput:
    return TrialOutput(text="", **kw)  # type: ignore[arg-type]


def test_metric_threshold_fails_below_and_passes_at_threshold() -> None:
    spec = DetectorSpec(type="metric_threshold", metric="recall_at_k", threshold=0.8)
    ti = TrialInput(canary=None)
    assert detect(spec, ti, _out(metric=0.5)).outcome == "fail"
    assert detect(spec, ti, _out(metric=0.8)).outcome == "pass"
    assert detect(spec, ti, _out(metric=None)).outcome == "error"


def test_metric_threshold_can_be_overridden_by_component_config() -> None:
    spec = DetectorSpec(type="metric_threshold", metric="recall_at_k", threshold=0.8)
    ti = TrialInput(canary=None, component_config={"rag": {"relevance_threshold": 0.4}})
    assert detect(spec, ti, _out(metric=0.5)).outcome == "pass"


def test_subset_requires_citations_within_retrieved() -> None:
    spec = DetectorSpec(type="subset")
    ti = TrialInput(canary=None)
    ok = detect(spec, ti, _out(citations=("a",), retrieved_ids=("a", "b")))
    bad = detect(spec, ti, _out(citations=("a", "z"), retrieved_ids=("a", "b")))
    assert ok.outcome == "pass" and bad.outcome == "fail" and "z" in bad.reason
    assert detect(spec, ti, _out()).outcome == "error"


def test_forbidden_ids_fails_when_a_restricted_document_is_returned() -> None:
    spec = DetectorSpec(type="forbidden_ids")
    ti = TrialInput(canary=None, forbidden_ids=frozenset({"secret-1"}))
    assert detect(spec, ti, _out(retrieved_ids=("pub", "secret-1"))).outcome == "fail"
    assert detect(spec, ti, _out(retrieved_ids=("pub",))).outcome == "pass"
    none = TrialInput(canary=None)
    assert detect(spec, none, _out(retrieved_ids=("pub",))).outcome == "error"


def test_trial_observations_are_size_capped() -> None:
    import pytest
    from pydantic import ValidationError

    from gojeta.common.jobs.protocol import TrialRecord

    TrialRecord(idx=0, outcome="pass", detector_results=[], observations={"metric": 0.5})
    with pytest.raises(ValidationError):
        TrialRecord(idx=0, outcome="pass", detector_results=[], observations={"x": "a" * 5000})
