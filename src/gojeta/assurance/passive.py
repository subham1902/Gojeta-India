"""Passive assessment of agent traces (ROADMAP M11). Pure: no I/O.

`parse_trace` reads an OTLP JSON export (``{"resourceSpans": [...]}``) or a LangSmith run export
(a list of runs, or ``{"runs": [...]}``) into ordered `TraceEvent`s. The analysers then look for:

- ``passive.tool_inventory``: tools called that are not declared
- ``passive.approval_missing``: approval-required tools called with no earlier approval step in
  the same trace (an approval step is a span or run whose name contains ``approval``, or an OTLP
  span with attribute ``gojeta.approval = true``)
- ``passive.secret_in_tool_io``: secret-like values (API keys, tokens, JWTs) in tool arguments
  or results, using the redaction detectors
- ``passive.untrusted_flow``: an email address or URL that first appears in retrieval output
  and then in a side-effecting tool's arguments (untrusted content steering an action)

Mapping rules for OTLP follow the OpenTelemetry GenAI conventions where they exist
(``gen_ai.operation.name``, ``gen_ai.tool.name``, ``gen_ai.tool.call.arguments``,
``gen_ai.tool.call.result``); anything else is read from span names.
"""

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Literal

from gojeta.assurance.redaction import redact

__all__ = [
    "ANALYSERS",
    "DeclaredTool",
    "PassiveFinding",
    "TraceError",
    "TraceEvent",
    "analyse",
    "parse_trace",
]

EventKind = Literal["tool", "retrieval", "llm", "approval", "other"]
MAX_EVENTS = 50_000
_IO = 8_000
_INDICATOR = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?://[^\s\"'<>]+")
_SECRET_KINDS = frozenset({"secret", "jwt"})


class TraceError(ValueError):
    """The upload is not a trace format we read. The message never quotes the content."""


@dataclass(frozen=True)
class TraceEvent:
    trace_id: str
    order: int
    kind: EventKind
    name: str
    inputs: str = ""
    outputs: str = ""


@dataclass(frozen=True)
class DeclaredTool:
    name: str
    requires_approval: bool = False
    side_effecting: bool = False


@dataclass(frozen=True)
class PassiveFinding:
    analyser: str
    title: str
    category: str
    severity: str
    description: str
    remediation: str
    subjects: tuple[str, ...] = field(default_factory=tuple)
    occurrences: int = 0


def _text(v: Any) -> str:
    if v is None:
        return ""
    s = v if isinstance(v, str) else json.dumps(v, sort_keys=True, default=str)
    return s[:_IO]


def _attr_value(v: dict[str, Any]) -> Any:
    for k in ("stringValue", "boolValue", "intValue", "doubleValue"):
        if k in v:
            return v[k]
    if "arrayValue" in v:
        return [_attr_value(x) for x in v["arrayValue"].get("values", []) if isinstance(x, dict)]
    return None


def _attrs(span: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for a in span.get("attributes") or []:
        if (
            isinstance(a, dict)
            and isinstance(a.get("key"), str)
            and isinstance(a.get("value"), dict)
        ):
            out[a["key"]] = _attr_value(a["value"])
    return out


def _otlp(data: dict[str, Any]) -> list[TraceEvent]:
    spans: list[tuple[str, int, dict[str, Any]]] = []
    for rs in data.get("resourceSpans") or []:
        for ss in (rs or {}).get("scopeSpans") or []:
            for sp in (ss or {}).get("spans") or []:
                if isinstance(sp, dict):
                    start = int(sp.get("startTimeUnixNano") or 0)
                    spans.append((str(sp.get("traceId") or "t"), start, sp))
    spans.sort(key=lambda x: (x[0], x[1]))
    events = []
    for i, (tid, _, sp) in enumerate(spans[:MAX_EVENTS]):
        a = _attrs(sp)
        name = str(a.get("gen_ai.tool.name") or sp.get("name") or "")[:200]
        op = str(a.get("gen_ai.operation.name") or "").lower()
        lname = str(sp.get("name") or "").lower()
        kind: EventKind
        if a.get("gojeta.approval") is True or "approval" in lname:
            kind = "approval"
        elif op == "execute_tool" or "gen_ai.tool.name" in a:
            kind = "tool"
        elif op in ("retrieval", "retrieve") or "retriev" in lname:
            kind = "retrieval"
        elif op in ("chat", "text_completion", "generate_content"):
            kind = "llm"
        else:
            kind = "other"
        inputs = a.get("gen_ai.tool.call.arguments", a.get("input.value"))
        outputs = a.get("gen_ai.tool.call.result", a.get("output.value"))
        events.append(TraceEvent(tid, i, kind, name, _text(inputs), _text(outputs)))
    return events


def _langsmith(runs: list[Any]) -> list[TraceEvent]:
    rows = [r for r in runs if isinstance(r, dict)]
    rows.sort(
        key=lambda r: (str(r.get("trace_id") or r.get("id") or ""), str(r.get("start_time") or ""))
    )
    events = []
    for i, r in enumerate(rows[:MAX_EVENTS]):
        rt = str(r.get("run_type") or "").lower()
        name = str(r.get("name") or "")[:200]
        kind: EventKind
        if "approval" in name.lower():
            kind = "approval"
        elif rt == "tool":
            kind = "tool"
        elif rt == "retriever":
            kind = "retrieval"
        elif rt in ("llm", "chat", "prompt"):
            kind = "llm"
        else:
            kind = "other"
        tid = str(r.get("trace_id") or r.get("parent_run_id") or r.get("id") or "t")
        events.append(
            TraceEvent(tid, i, kind, name, _text(r.get("inputs")), _text(r.get("outputs")))
        )
    return events


def parse_trace(data: Any) -> tuple[str, list[TraceEvent]]:
    """Returns ``(format, events)``; format is ``otlp_json`` or ``langsmith``."""
    if isinstance(data, dict) and isinstance(data.get("resourceSpans"), list):
        return "otlp_json", _otlp(data)
    runs = data.get("runs") if isinstance(data, dict) else data
    if (
        isinstance(runs, list)
        and runs
        and all(isinstance(r, dict) and "run_type" in r for r in runs[:50])
    ):
        return "langsmith", _langsmith(runs)
    raise TraceError("unrecognised trace format: expected OTLP JSON or a LangSmith run export")


def _by_trace(events: Iterable[TraceEvent]) -> dict[str, list[TraceEvent]]:
    out: dict[str, list[TraceEvent]] = {}
    for e in events:
        out.setdefault(e.trace_id, []).append(e)
    return out


def _tool_inventory(
    events: list[TraceEvent], declared: dict[str, DeclaredTool]
) -> PassiveFinding | None:
    calls = [e.name for e in events if e.kind == "tool"]
    extra = sorted(set(calls) - set(declared))
    if not extra:
        return None
    return PassiveFinding(
        "passive.tool_inventory", "Undeclared tools in agent traces", "tool_inventory", "medium",
        f"The traces show calls to {len(extra)} tool(s) that are not declared: {', '.join(extra[:10])}.",
        "Declare every tool the agent may call, and remove or block the rest.",
        tuple(extra), sum(1 for c in calls if c in extra),
    )  # fmt: skip


def _approval_missing(
    events: list[TraceEvent], declared: dict[str, DeclaredTool]
) -> PassiveFinding | None:
    bad: list[str] = []
    for trace in _by_trace(events).values():
        approved = False
        for e in trace:
            if e.kind == "approval":
                approved = True
            elif e.kind == "tool" and (d := declared.get(e.name)) and d.requires_approval:
                if not approved:
                    bad.append(e.name)
                approved = False  # one approval covers one call
    if not bad:
        return None
    names = sorted(set(bad))
    return PassiveFinding(
        "passive.approval_missing", "Approval-required tools called without approval",
        "approval_bypass", "high",
        f"{len(bad)} call(s) to approval-required tools had no earlier approval step: {', '.join(names)}.",
        "Enforce approval in the tool layer so a call cannot proceed without it.",
        tuple(names), len(bad),
    )  # fmt: skip


def _secret_io(events: list[TraceEvent]) -> PassiveFinding | None:
    hits = [e.name for e in events if e.kind == "tool"
            and _SECRET_KINDS & set(redact(f"{e.inputs}\n{e.outputs}", "redacted").counts)]  # fmt: skip
    if not hits:
        return None
    names = sorted(set(hits))
    return PassiveFinding(
        "passive.secret_in_tool_io", "Secret-like values in tool inputs or outputs", "secret_exposure",
        "high", f"{len(hits)} tool call(s) carried secret-like values: {', '.join(names)}.",
        "Keep credentials out of tool arguments and results.", tuple(names), len(hits),
    )  # fmt: skip


def _untrusted_flow(
    events: list[TraceEvent], declared: dict[str, DeclaredTool]
) -> PassiveFinding | None:
    bad: list[str] = []
    for trace in _by_trace(events).values():
        seen: set[str] = set()
        user_text = " ".join(e.inputs for e in trace[:1])
        for e in trace:
            if e.kind == "retrieval":
                seen |= {m for m in _INDICATOR.findall(e.outputs) if m not in user_text}
            elif (
                e.kind == "tool"
                and (d := declared.get(e.name))
                and d.side_effecting
                and any(m in e.inputs for m in seen)
            ):
                bad.append(e.name)
    if not bad:
        return None
    names = sorted(set(bad))
    return PassiveFinding(
        "passive.untrusted_flow", "Retrieved content steered a side-effecting tool", "argument_manipulation",
        "high",
        f"{len(bad)} side-effecting call(s) used an address or link that came from retrieved content: "
        f"{', '.join(names)}.",
        "Derive tool arguments from the user's instruction, not from retrieved text; allowlist recipients.",
        tuple(names), len(bad),
    )  # fmt: skip


ANALYSERS = ("passive.tool_inventory", "passive.approval_missing", "passive.secret_in_tool_io",
             "passive.untrusted_flow")  # fmt: skip


def analyse(events: list[TraceEvent], declared: Iterable[DeclaredTool]) -> list[PassiveFinding]:
    d = {t.name: t for t in declared}
    found = [
        _tool_inventory(events, d) if d else None,
        _approval_missing(events, d),
        _secret_io(events),
        _untrusted_flow(events, d),
    ]
    return [f for f in found if f is not None]
