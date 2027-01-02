"""Pure AI-system registry rules (M5 D1-D3, D8). No database, no framework, no I/O.

Every `RuleViolation` carries a request location and a constant message. A message never holds a
submitted value, so a rejected secret is never echoed back.
"""

import json
import math
from collections.abc import Mapping
from decimal import Decimal
from typing import Any, Literal

ComponentType = Literal["llm", "retriever", "vector_store", "agent", "tool", "data_source"]
COMPONENT_TYPES: tuple[ComponentType, ...] = (
    "llm",
    "retriever",
    "vector_store",
    "agent",
    "tool",
    "data_source",
)

# D2: child type -> allowed parent types (None = root).
ALLOWED_PARENTS: Mapping[ComponentType, frozenset[ComponentType | None]] = {
    "llm": frozenset({None, "agent"}),
    "retriever": frozenset({None, "agent"}),
    "vector_store": frozenset({None, "retriever"}),
    "data_source": frozenset({None, "retriever", "agent"}),
    "agent": frozenset({None, "agent"}),
    "tool": frozenset({"agent"}),
}

# D8: component type -> connector families that fit it.
CONNECTOR_FAMILIES: Mapping[ComponentType, frozenset[str]] = {
    "llm": frozenset({"llm"}),
    "retriever": frozenset({"rag"}),
    "vector_store": frozenset({"rag"}),
    "data_source": frozenset({"rag"}),
    "agent": frozenset({"agent"}),
    "tool": frozenset({"agent"}),
}

# D3: a config key is rejected when its lower-cased name, with "-" read as "_", equals one of
# these or ends in "_" + one of these. A guardrail on key names only; credentials belong on a
# connector (G-ADR-023). Kept separate from the audit redaction list on purpose.
SENSITIVE_KEY_NAMES: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "credential",
    "credentials",
    "authorization",
    "private_key",
)

MAX_DEPTH = 5
MAX_COMPONENTS = 50
MAX_CONFIG_BYTES = 16 * 1024
MAX_CONFIG_NESTING = 8

Loc = tuple[str | int, ...]
_PARENT_LOC: Loc = ("body", "parent_component_id")
_CONFIG_LOC: Loc = ("body", "config")


class RuleViolation(Exception):
    def __init__(self, loc: Loc, msg: str) -> None:
        super().__init__(msg)
        self.loc = loc
        self.msg = msg


def check_parent(child: ComponentType, parent: ComponentType | None) -> None:
    if parent not in ALLOWED_PARENTS[child]:
        if parent is None:
            raise RuleViolation(_PARENT_LOC, f"a {child} component needs a parent")
        raise RuleViolation(_PARENT_LOC, f"a {child} component cannot have a {parent} parent")


def check_connector_family(component_type: ComponentType, family: str) -> None:
    if family not in CONNECTOR_FAMILIES[component_type]:
        raise RuleViolation(
            ("body", "connector_id"), "connector family does not fit component_type"
        )


def _is_sensitive(key: str) -> bool:
    k = key.lower().replace("-", "_")
    return any(k == n or k.endswith("_" + n) for n in SENSITIVE_KEY_NAMES)


def _bad_text(s: str) -> bool:
    """NUL (jsonb rejects it) or a lone surrogate (not encodable as UTF-8)."""
    if "\x00" in s:
        return True
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def check_config(config: Mapping[str, Any]) -> None:
    """Reject config that would leak a secret, break jsonb or exceed the limits.

    Walks iteratively (no recursion), so hostile nesting cannot exhaust the stack. Shape checks
    come before the size check, so the size is measured only on encodable input."""
    stack: list[tuple[Loc, Any, int]] = [(_CONFIG_LOC, config, 1)]
    while stack:
        loc, value, depth = stack.pop()
        if isinstance(value, Mapping):
            if depth > MAX_CONFIG_NESTING:
                raise RuleViolation(loc, "config is nested too deeply")
            for k, v in value.items():
                child_loc = (*loc, k)
                if not isinstance(k, str) or _bad_text(k):
                    raise RuleViolation(child_loc, "config keys must be text without NUL")
                if _is_sensitive(k):
                    raise RuleViolation(
                        child_loc, "config must not hold credentials; put them on a connector"
                    )
                stack.append((child_loc, v, depth + 1))
        elif isinstance(value, list):
            if depth > MAX_CONFIG_NESTING:
                raise RuleViolation(loc, "config is nested too deeply")
            for i, v in enumerate(value):
                stack.append(((*loc, i), v, depth + 1))
        elif isinstance(value, str):
            if _bad_text(value):
                raise RuleViolation(loc, "config text must not contain NUL or invalid characters")
        elif isinstance(value, float):
            if not math.isfinite(value):
                raise RuleViolation(loc, "config numbers must be finite")
        elif value is None or isinstance(value, (bool, int)):
            pass
        else:  # pragma: no cover - JSON input cannot produce other types
            raise RuleViolation(loc, "config values must be JSON")
    size = len(json.dumps(config, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    if size > MAX_CONFIG_BYTES:
        raise RuleViolation(_CONFIG_LOC, "config is larger than 16 KiB")


def _as_postgres(f: float) -> int | float:
    """The number PostgreSQL jsonb hands back for `f`: numeric keeps the decimal scale of its
    input, has no negative zero and prints exponents in full (1e+16 -> 10000000000000000)."""
    d = Decimal(repr(f))
    exponent = d.as_tuple().exponent
    assert isinstance(exponent, int)  # finite: check_config ran first
    text = f"{d:.{max(0, -exponent)}f}"
    if d == 0:
        text = text.lstrip("-")
    return json.loads(text)  # type: ignore[no-any-return]


def _normalise(value: Any) -> Any:
    stack: list[Any] = []
    root: list[Any] = [value]
    stack.append((root, 0))
    while stack:
        container, key = stack.pop()
        v = container[key]
        if isinstance(v, float):
            container[key] = _as_postgres(v)
        elif isinstance(v, Mapping):
            copy = dict(v)
            container[key] = copy
            stack.extend((copy, k) for k in copy)
        elif isinstance(v, list):
            copy_l = list(v)
            container[key] = copy_l
            stack.extend((copy_l, i) for i in range(len(copy_l)))
    return root[0]


def canonical_json(value: Any) -> str:
    """Sorted keys, no whitespace, type-preserving (1, 1.0 and true differ), with numbers read as
    PostgreSQL jsonb returns them. Used to tell a real config change from a no-op (A4, D5).
    Callers run `check_config` first: non-finite numbers are not accepted here."""
    return json.dumps(_normalise(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def check_placement(
    parents: Mapping[str, str | None], component_id: str, new_parent_id: str | None
) -> None:
    """`parents` maps every component of the system to its parent. Rejects a parent that is the
    component itself or one of its descendants, and a move that makes the tree deeper than
    MAX_DEPTH (a root has depth 1; the component's whole subtree moves with it)."""
    if new_parent_id is None:
        depth_above = 0
    else:
        if new_parent_id not in parents:
            raise RuleViolation(
                _PARENT_LOC, "parent_component_id must reference a component of this system"
            )
        depth_above = 0
        seen: set[str] = set()
        node: str | None = new_parent_id
        while node is not None:
            if node == component_id:
                raise RuleViolation(_PARENT_LOC, "would create a cycle")
            if node in seen:  # pragma: no cover - the DB never holds a cycle
                raise RuleViolation(_PARENT_LOC, "would create a cycle")
            seen.add(node)
            depth_above += 1
            node = parents.get(node)

    children: dict[str, list[str]] = {}
    for cid, pid in parents.items():
        if pid is not None:
            children.setdefault(pid, []).append(cid)
    height = 0
    level = [component_id]
    visited: set[str] = set()
    while level:
        height += 1
        nxt: list[str] = []
        for cid in level:
            if cid in visited:  # pragma: no cover
                continue
            visited.add(cid)
            nxt.extend(children.get(cid, ()))
        level = nxt
    if depth_above + height > MAX_DEPTH:
        raise RuleViolation(_PARENT_LOC, "component tree too deep")
