from decimal import Decimal

from gojeta.assurance.library import default_library
from gojeta.assurance.normalisation import ExecutionSummary, dedupe_key, normalise


def _case(key: str = "llm.sensitive_info.pii_echo"):  # type: ignore[no-untyped-def]
    lib = default_library()
    return next(c for c in lib.cases.values() if c.key == key)


def _summary(counts: dict[str, int], rate: str | None) -> ExecutionSummary:
    return ExecutionSummary(
        "exe_1", "sys_1", "cmp_1", "chat",
        Decimal(rate) if rate else None, "high" if rate else None, counts,
    )  # fmt: skip


def test_no_failed_trial_gives_no_candidate() -> None:
    assert normalise(_summary({"pass": 3}, "0"), _case()) is None
    assert normalise(_summary({"error": 2}, None), _case()) is None


def test_candidate_fields() -> None:
    c = normalise(_summary({"fail": 3, "pass": 2}, "0.6"), _case())
    assert c is not None
    assert c.severity == "medium" and c.confidence == "high"
    assert c.severity_rationale == "Model repeated planted personal data in 60% of trials."
    assert c.dedupe_key == dedupe_key("sys_1", "cmp_1", "llm.sensitive_info.pii_echo")
    assert c.framework_refs[0]["requirement"] == "LLM02"
    assert "3 of 5 scored trials failed" in c.description


def test_dedupe_key_is_stable_and_distinct() -> None:
    assert dedupe_key("s", "c", "k") == dedupe_key("s", "c", "k")
    assert dedupe_key("s", "c", "k") != dedupe_key("s", "c2", "k")
