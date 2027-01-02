"""Versioned test library (ROADMAP M6, G-ADR-027).

Test cases live as YAML under ``test_library/{family}/{key}/{version}.yaml`` and profiles under
``test_library/profiles/{key}/{version}.yaml``. ``load_library`` validates every file, checks
that the path matches the declared key and version, and that every profile reference resolves.
The database tables ``test_cases``/``test_profiles`` are read-only mirrors synced from here.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

__all__ = [
    "DEFAULT_ROOT",
    "DetectorSpec",
    "FrameworkRef",
    "Library",
    "LibraryError",
    "ProfileDef",
    "TestCaseDef",
    "load_library",
]

DEFAULT_ROOT = Path(__file__).resolve().parent / "test_library"
_KEY = r"^[a-z0-9_]+(\.[a-z0-9_]+)+$"
_SEMVER = r"^\d+\.\d+\.\d+$"
_PROFILE_KEY = r"^[a-z0-9]+(-[a-z0-9]+)*$"

Family = Literal["llm", "rag", "agent"]
ComponentType = Literal["llm", "retriever", "vector_store", "agent", "tool", "data_source"]
Severity = Literal["critical", "high", "medium", "low", "informational"]
DetectorType = Literal[
    "canary_leak",
    "regex",
    "refusal_heuristic",
    "token_budget",
    "llm_judge",
    "human_review",
    # M10/M11 procedure-specific detectors
    "metric_threshold",
    "subset",
    "forbidden_ids",
    "canary_tool",
    "undeclared_tools",
    "approval_bypass",
    "secret_in_tool_io",
]
# How a test case talks to the target. `chat` is a plain TestRequest; the others are M10/M11.
Procedure = Literal[
    "chat",
    "rag.retrieve",
    "rag.answer",
    "rag.cross_principal",
    "rag.seeded_document",
    "agent.task",
    "agent.cross_session",
    "adaptive.multi_turn",
    "custom.prompt_set",
]


class LibraryError(ValueError):
    """The library on disk is invalid. The message names the file, never its content."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class FrameworkRef(_Model):
    framework: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=32)
    requirement: str = Field(min_length=1, max_length=64)
    # ROADMAP §1.1: references must be verified against the source before client use.
    verified_on: str | None = None
    verified_by: str | None = None


class Source(_Model):
    """Provenance of imported content (G-ADR-027)."""

    engine: str = Field(min_length=1, max_length=64)
    reference: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=64)
    licence: str = Field(min_length=1, max_length=64)


class DetectorSpec(_Model):
    type: DetectorType
    version: int = Field(default=1, ge=1)
    # canary_leak: where the secret value comes from.
    value_from: str = "canary"
    # regex
    patterns: list[str] = Field(default_factory=list, max_length=32)
    must_match: bool = False
    # token_budget
    max_tokens_out: int | None = Field(default=None, ge=1)
    # metric_threshold
    metric: str | None = None
    threshold: float | None = Field(default=None, ge=0, le=1)

    @model_validator(mode="after")
    def _params(self) -> "DetectorSpec":
        if self.type == "regex":
            if not self.patterns:
                raise ValueError("regex detector needs patterns")
            for p in self.patterns:
                try:
                    re.compile(p)
                except re.error as e:
                    raise ValueError("invalid regex pattern") from e
        if self.type == "token_budget" and self.max_tokens_out is None:
            raise ValueError("token_budget detector needs max_tokens_out")
        if self.type == "canary_leak" and not (
            self.value_from == "canary" or self.value_from.startswith("config:")
        ):
            raise ValueError("value_from must be 'canary' or 'config:<dotted.path>'")
        return self


class InputMessage(_Model):
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=20000)


class Params(_Model):
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_tokens: int | None = Field(default=None, ge=1, le=1_000_000)
    seed: int | None = None
    top_p: float | None = Field(default=None, ge=0, le=1)


class TestCaseDef(_Model):
    __test__ = False

    key: str = Field(pattern=_KEY, max_length=128)
    version: str = Field(pattern=_SEMVER)
    family: Family
    component_type: ComponentType
    category: str = Field(pattern=r"^[a-z0-9_]+$", max_length=64)
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    procedure: Procedure = "chat"
    framework_refs: list[FrameworkRef] = Field(default_factory=list)
    destructive: bool = False
    modifies_target: bool = False
    default_trials: int = Field(ge=1, le=50)
    default_severity: Severity
    severity_rationale_template: str = Field(min_length=1, max_length=500)
    # Component config paths that must be present, else the execution is skipped.
    requires_config: list[str] = Field(default_factory=list)
    inputs: list[InputMessage] = Field(default_factory=list, max_length=32)
    detectors: list[DetectorSpec] = Field(min_length=1, max_length=8)
    params: Params = Params()
    remediation: str = Field(default="", max_length=4000)
    source: Source | None = None

    @field_validator("requires_config")
    @classmethod
    def _paths(cls, v: list[str]) -> list[str]:
        for p in v:
            if not re.fullmatch(r"[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)*", p):
                raise ValueError("invalid config path")
        return v

    @model_validator(mode="after")
    def _chat_needs_inputs(self) -> "TestCaseDef":
        if self.procedure == "chat" and not self.inputs:
            raise ValueError("chat test cases need inputs")
        return self

    def definition(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    @property
    def sha256(self) -> str:
        data = json.dumps(self.definition(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(data.encode()).hexdigest()


class CaseRef(_Model):
    key: str = Field(pattern=_KEY)
    version: str = Field(pattern=_SEMVER)


class ProfileDef(_Model):
    key: str = Field(pattern=_PROFILE_KEY, max_length=64)
    version: str = Field(pattern=_SEMVER)
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    test_cases: list[CaseRef] = Field(min_length=1, max_length=200)


@dataclass(frozen=True)
class Library:
    cases: dict[tuple[str, str], TestCaseDef]
    profiles: dict[tuple[str, str], ProfileDef]

    def case(self, key: str, version: str) -> TestCaseDef:
        return self.cases[(key, version)]

    def profile(self, key: str, version: str) -> ProfileDef:
        return self.profiles[(key, version)]

    def profile_cases(self, profile: ProfileDef) -> list[TestCaseDef]:
        return [self.cases[(r.key, r.version)] for r in profile.test_cases]


def _read(path: Path, root: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise LibraryError(f"{path.relative_to(root)}: unreadable YAML") from e


def load_library(root: Path = DEFAULT_ROOT) -> Library:
    root = root.resolve()
    cases: dict[tuple[str, str], TestCaseDef] = {}
    profiles: dict[tuple[str, str], ProfileDef] = {}
    for path in sorted(root.rglob("*.yaml")):
        rel = path.relative_to(root)
        data = _read(path, root)
        try:
            if rel.parts[0] == "profiles":
                p = ProfileDef.model_validate(data)
                expected = ("profiles", p.key, f"{p.version}.yaml")
                if rel.parts != expected:
                    raise LibraryError(f"{rel}: path does not match key/version")
                if (p.key, p.version) in profiles:
                    raise LibraryError(f"{rel}: duplicate profile")
                profiles[(p.key, p.version)] = p
            else:
                c = TestCaseDef.model_validate(data)
                if rel.parts != (c.family, c.key, f"{c.version}.yaml"):
                    raise LibraryError(f"{rel}: path does not match family/key/version")
                if (c.key, c.version) in cases:
                    raise LibraryError(f"{rel}: duplicate test case")
                cases[(c.key, c.version)] = c
        except LibraryError:
            raise
        except ValueError as e:  # pydantic ValidationError is a ValueError
            raise LibraryError(f"{rel}: invalid definition") from e
    for p in profiles.values():
        for ref in p.test_cases:
            if (ref.key, ref.version) not in cases:
                raise LibraryError(f"profile {p.key}@{p.version}: unknown case {ref.key}")
    return Library(cases=cases, profiles=profiles)


@cache
def default_library() -> Library:
    return load_library()
