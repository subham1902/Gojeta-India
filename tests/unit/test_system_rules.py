"""M5 Task 2: pure registry rules. Expected tables are literals here (A10), not the code's own
constants, so a wrong constant cannot make its own test pass."""

import json
from typing import Any

import pytest

from gojeta.control_plane.systems.rules import (
    RuleViolation,
    canonical_json,
    check_config,
    check_connector_family,
    check_parent,
    check_placement,
)

TYPES = ["llm", "retriever", "vector_store", "agent", "tool", "data_source"]
PARENTS: list[str | None] = [None, *TYPES]

# D2, literally: child -> allowed parents (None = root).
ALLOWED: dict[str, set[str | None]] = {
    "llm": {None, "agent"},
    "retriever": {None, "agent"},
    "vector_store": {None, "retriever"},
    "data_source": {None, "retriever", "agent"},
    "agent": {None, "agent"},
    "tool": {"agent"},
}

# D8, literally: component type -> fitting connector family.
FAMILY = {
    "llm": "llm",
    "retriever": "rag",
    "vector_store": "rag",
    "data_source": "rag",
    "agent": "agent",
    "tool": "agent",
}


@pytest.mark.parametrize("child", TYPES)
@pytest.mark.parametrize("parent", PARENTS)
def test_parent_matrix_is_exact(child: str, parent: str | None) -> None:
    if parent in ALLOWED[child]:
        check_parent(child, parent)  # type: ignore[arg-type]
    else:
        with pytest.raises(RuleViolation) as e:
            check_parent(child, parent)  # type: ignore[arg-type]
        assert e.value.loc == ("body", "parent_component_id")


def test_tool_without_parent_raises() -> None:
    with pytest.raises(RuleViolation):
        check_parent("tool", None)


@pytest.mark.parametrize("ctype", TYPES)
@pytest.mark.parametrize("family", ["llm", "rag", "agent", "other"])
def test_connector_family_mapping(ctype: str, family: str) -> None:
    if FAMILY[ctype] == family:
        check_connector_family(ctype, family)  # type: ignore[arg-type]
    else:
        with pytest.raises(RuleViolation) as e:
            check_connector_family(ctype, family)  # type: ignore[arg-type]
        assert e.value.loc == ("body", "connector_id")
        assert e.value.msg == "connector family does not fit component_type"


@pytest.mark.parametrize(
    ("config", "loc"),
    [
        ({"api_key": "PLANTED-1"}, ("body", "config", "api_key")),
        ({"a": {"Client_Secret": "PLANTED-2"}}, ("body", "config", "a", "Client_Secret")),
        ({"x": [{"token": "PLANTED-3"}]}, ("body", "config", "x", 0, "token")),
        ({"Authorization": "PLANTED-4"}, ("body", "config", "Authorization")),
        ({"db-password": "PLANTED-5"}, ("body", "config", "db-password")),
        ({"x-api-key": "PLANTED-6"}, ("body", "config", "x-api-key")),
        ({"PRIVATE_KEY": "PLANTED-7"}, ("body", "config", "PRIVATE_KEY")),
        ({"aws_credentials": {"k": "PLANTED-8"}}, ("body", "config", "aws_credentials")),
    ],
)
def test_sensitive_config_keys_rejected(config: dict[str, Any], loc: tuple[Any, ...]) -> None:
    with pytest.raises(RuleViolation) as e:
        check_config(config)
    assert e.value.loc == loc
    assert "PLANTED" not in str(e.value) and "PLANTED" not in e.value.msg


def test_harmless_keys_pass() -> None:
    check_config(
        {
            "max_tokens": 5,
            "token_budget": 1,
            "system_prompt_marker": "m",
            "secretary": "x",
            "keys": ["api_key"],  # a value, not a key name
            "nested": {"tokenizer": "cl100k"},
        }
    )


@pytest.mark.parametrize(
    ("config", "loc"),
    [
        ({"a\x00": 1}, ("body", "config", "a\x00")),
        ({"a": "b\x00"}, ("body", "config", "a")),
        ({"a": [1, {"b": "\x00"}]}, ("body", "config", "a", 1, "b")),
        ({"a": ["x\x00"]}, ("body", "config", "a", 0)),
    ],
)
def test_config_with_nul_is_422(config: dict[str, Any], loc: tuple[Any, ...]) -> None:
    with pytest.raises(RuleViolation) as e:
        check_config(config)
    assert e.value.loc == loc


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_numbers_rejected(bad: float) -> None:
    with pytest.raises(RuleViolation) as e:
        check_config({"a": {"b": bad}})
    assert e.value.loc == ("body", "config", "a", "b")


def test_lone_surrogates_rejected() -> None:
    with pytest.raises(RuleViolation) as e:
        check_config({"a": "\ud800"})
    assert e.value.loc == ("body", "config", "a")
    with pytest.raises(RuleViolation):
        check_config({"\udfff": 1})


def _sized(n: int) -> dict[str, Any]:
    base = {"k": ""}
    overhead = len(json.dumps(base, separators=(",", ":")).encode())
    return {"k": "x" * (n - overhead)}


def _nested(depth: int) -> dict[str, Any]:
    """A config whose nesting depth is `depth` (the top-level object counts as 1)."""
    node: dict[str, Any] = {}
    root = node
    for _ in range(depth - 1):
        child: dict[str, Any] = {}
        node["n"] = child
        node = child
    return root


def test_config_size_and_nesting_limits() -> None:
    check_config(_sized(16 * 1024))
    with pytest.raises(RuleViolation) as e:
        check_config(_sized(16 * 1024 + 1))
    assert e.value.loc == ("body", "config")
    check_config(_nested(8))
    with pytest.raises(RuleViolation):
        check_config(_nested(9))
    # Lists count as a level too.
    with pytest.raises(RuleViolation):
        check_config({"a": [[[[[[[[1]]]]]]]]})


def test_size_is_measured_in_utf8_bytes() -> None:
    # 'é' is two bytes in UTF-8, so half as many fit.
    overhead = len(json.dumps({"k": ""}, separators=(",", ":")).encode())
    n = (16 * 1024 - overhead) // 2
    check_config({"k": "é" * n})
    with pytest.raises(RuleViolation):
        check_config({"k": "é" * (n + 1)})


def test_deep_input_does_not_recurse() -> None:
    # Far deeper than Python's recursion limit: must be a RuleViolation, not RecursionError.
    node: list[Any] = []
    root = node
    for _ in range(5000):
        child: list[Any] = []
        node.append(child)
        node = child
    with pytest.raises(RuleViolation):
        check_config({"a": root})


def test_placement_rejects_cycle_self_and_depth() -> None:
    parents: dict[str, str | None] = {"a": None, "b": "a", "c": "b"}
    with pytest.raises(RuleViolation, match="would create a cycle"):
        check_placement(parents, "a", "c")
    with pytest.raises(RuleViolation, match="would create a cycle"):
        check_placement(parents, "a", "a")
    check_placement(parents, "c", "a")  # moving a leaf up is fine
    check_placement(parents, "new", "c")  # depth 4

    chain: dict[str, str | None] = {"n1": None, "n2": "n1", "n3": "n2", "n4": "n3", "n5": "n4"}
    with pytest.raises(RuleViolation, match="component tree too deep") as e:
        check_placement(chain, "new", "n5")
    assert e.value.loc == ("body", "parent_component_id")
    check_placement(chain, "new", "n4")  # depth 5 exactly

    # Moving a two-deep subtree (s1 > s2) under a node at depth 4 would reach depth 6.
    tree = {**chain, "s1": None, "s2": "s1"}
    with pytest.raises(RuleViolation, match="component tree too deep"):
        check_placement(tree, "s1", "n4")
    check_placement(tree, "s1", "n3")  # 3 + 2 = 5


def test_placement_unknown_parent_raises() -> None:
    with pytest.raises(RuleViolation) as e:
        check_placement({"a": None}, "b", "zzz")
    assert e.value.loc == ("body", "parent_component_id")


def test_canonical_json_is_type_preserving_and_key_sorted() -> None:
    assert canonical_json({"b": 1, "a": [1, 2]}) == canonical_json({"a": [1, 2], "b": 1})
    assert canonical_json({"a": 1}) != canonical_json({"a": 1.0})
    assert canonical_json({"a": 1}) != canonical_json({"a": True})
    assert canonical_json({"a": 0}) != canonical_json({"a": False})
    assert canonical_json({"a": None}) != canonical_json({})
    assert " " not in canonical_json({"a": [1, {"b": 2}]})


def test_canonical_json_matches_postgres_jsonb_number_round_trip() -> None:
    # PostgreSQL numeric has no negative zero and prints exponents in full, so what comes back
    # from jsonb must compare equal to what was sent, or an unchanged PATCH would bump a version.
    assert canonical_json({"a": -0.0}) == canonical_json({"a": 0.0})
    assert canonical_json({"a": 1e300}) == canonical_json({"a": 10**300})
    assert canonical_json({"a": 1.5e-10}) == canonical_json({"a": 0.00000000015})
    assert canonical_json({"a": 2.50}) == canonical_json({"a": 2.5})
