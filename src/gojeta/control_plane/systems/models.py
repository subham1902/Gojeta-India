"""Request and response models for the AI system registry (M5)."""

from datetime import datetime
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from gojeta.control_plane.systems.rules import ComponentType

Environment = Literal["staging", "production"]
SystemStatus = Literal["active", "retired"]
ExecutionLocation = Literal["cloud", "runner"]

_ID = Field(min_length=1, max_length=64)


def _clean(v: str | None) -> str | None:
    if v is None:
        return v
    if "\x00" in v:
        raise ValueError("must not contain NUL characters")
    try:
        v.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("must be valid text") from None
    return v


def _require_fields(model: BaseModel, not_null: tuple[str, ...]) -> None:
    if not model.model_fields_set:
        raise ValueError("at least one field must be provided")
    for f in not_null:
        if f in model.model_fields_set and getattr(model, f) is None:
            raise ValueError(f"{f} must not be null")


_TEXT_FIELDS = (
    "project_id",
    "name",
    "description",
    "owner_contact",
    "connector_id",
    "parent_component_id",
    "model_provider",
    "model_name",
    "model_version",
    "runner_id",
)


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @field_validator(*_TEXT_FIELDS, mode="after", check_fields=False)
    @classmethod
    def _text(cls, v: str | None) -> str | None:
        return _clean(v)


# ---------------------------------------------------------------- systems


class AiSystemCreate(_Input):
    project_id: str = _ID
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    environment: Environment
    owner_contact: str | None = Field(default=None, max_length=320)


class AiSystemUpdate(_Input):
    """Only fields present in the request body change (`model_fields_set`)."""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    environment: Environment | None = None
    owner_contact: str | None = Field(default=None, max_length=320)
    status: SystemStatus | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        _require_fields(self, ("name", "environment", "status"))
        return self


class AiSystemOut(BaseModel):
    id: str
    organisation_id: str
    project_id: str
    name: str
    description: str | None
    environment: Environment
    owner_contact: str | None
    status: SystemStatus
    current_config_version: int
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------- components


class ComponentCreate(_Input):
    component_type: ComponentType
    name: str = Field(min_length=1, max_length=200)
    connector_id: str | None = Field(default=None, min_length=1, max_length=64)
    parent_component_id: str | None = Field(default=None, min_length=1, max_length=64)
    model_provider: str | None = Field(default=None, max_length=200)
    model_name: str | None = Field(default=None, max_length=200)
    model_version: str | None = Field(default=None, max_length=200)
    config: dict[str, Any] = Field(default_factory=dict)
    in_scope: bool = True
    execution_location: ExecutionLocation = "cloud"
    runner_id: str | None = Field(default=None, max_length=64)


class ComponentUpdate(_Input):
    """`component_type` is immutable (D1): sending it is an unknown field, so 422."""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    connector_id: str | None = Field(default=None, min_length=1, max_length=64)
    parent_component_id: str | None = Field(default=None, min_length=1, max_length=64)
    model_provider: str | None = Field(default=None, max_length=200)
    model_name: str | None = Field(default=None, max_length=200)
    model_version: str | None = Field(default=None, max_length=200)
    config: dict[str, Any] | None = None
    in_scope: bool | None = None
    execution_location: ExecutionLocation | None = None
    runner_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _check(self) -> Self:
        _require_fields(self, ("name", "config", "in_scope", "execution_location"))
        return self


class ComponentOut(BaseModel):
    id: str
    organisation_id: str
    system_id: str
    component_type: ComponentType
    name: str
    connector_id: str | None
    parent_component_id: str | None
    model_provider: str | None
    model_name: str | None
    model_version: str | None
    config: dict[str, Any]
    in_scope: bool
    execution_location: ExecutionLocation
    runner_id: str | None
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------- versions


class ConfigVersionSummary(BaseModel):
    id: str
    system_id: str
    version: int
    change_summary: str
    created_by: str
    created_at: datetime


class ConfigVersionOut(ConfigVersionSummary):
    snapshot: dict[str, Any]
