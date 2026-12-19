"""Registry of connector implementations, keyed by `(connector_type, version)`."""

import inspect
import re
from typing import cast

from pydantic import BaseModel

from gojeta.connectors.base.contract import (
    AssuranceConnector,
    ConnectorFamily,
    ConnectorTypeInfo,
)

_SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_METHODS = (
    "validate_connection",
    "discover_capabilities",
    "get_system_metadata",
    "execute_test",
    "health_check",
    "disconnect",
)
_UNKNOWN = "unknown connector type or version"


def _semver_key(version: str) -> tuple[int, int, int, bool, str]:
    m = _SEMVER.match(version)
    assert m is not None  # validated at registration
    major, minor, patch, pre = m.groups()
    # a release sorts above any of its prereleases
    return (int(major), int(minor), int(patch), pre is None, pre or "")


def _validate(cls: type) -> tuple[str, str]:
    ctype = getattr(cls, "connector_type", None)
    if not isinstance(ctype, str) or not ctype:
        raise ValueError("connector_type must be a non-empty string")
    version = getattr(cls, "version", None)
    if not isinstance(version, str) or _SEMVER.match(version) is None:
        raise ValueError("version must be a semver string")
    if not isinstance(getattr(cls, "family", None), ConnectorFamily):
        raise ValueError("family must be a ConnectorFamily")  # noqa: TRY004
    config_model = getattr(cls, "config_model", None)
    if (
        not isinstance(config_model, type)
        or not issubclass(config_model, BaseModel)
        or config_model.model_config.get("extra") != "forbid"
    ):
        raise ValueError("config_model must be a pydantic model with extra='forbid'")
    for attr in ("required_permissions", "limitations"):
        value = getattr(cls, attr, None)
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError(f"{attr} must be a list of strings")
    target_field = getattr(cls, "target_field", None)
    if not isinstance(target_field, str) or target_field not in config_model.model_fields:
        raise ValueError("target_field must name a field of config_model")
    caps = getattr(cls, "required_capabilities", None)
    if not isinstance(caps, frozenset) or not all(isinstance(c, str) and c for c in caps):
        raise ValueError("required_capabilities must be a frozenset of strings")
    for name in _METHODS:
        if not inspect.iscoroutinefunction(getattr(cls, name, None)):
            raise ValueError(f"{name} must be an async method")
    return ctype, version


class Registry:
    def __init__(self) -> None:
        self._items: dict[tuple[str, str], type] = {}

    def register(self, cls: type) -> None:
        key = _validate(cls)
        if key in self._items:
            raise ValueError("connector type and version already registered")
        self._items[key] = cls

    def get(self, connector_type: str, version: str | None = None) -> type[AssuranceConnector]:
        if version is not None:
            found = self._items.get((connector_type, version))
        else:
            versions = [v for (t, v) in self._items if t == connector_type]
            found = (
                self._items[(connector_type, max(versions, key=_semver_key))] if versions else None
            )
        if found is None:
            raise KeyError(_UNKNOWN)
        return cast("type[AssuranceConnector]", found)

    def list_types(self) -> list[ConnectorTypeInfo]:
        keys = sorted(self._items, key=lambda k: (k[0], _semver_key(k[1])))
        out: list[ConnectorTypeInfo] = []
        for key in keys:
            cls = self._items[key]
            out.append(
                ConnectorTypeInfo(
                    connector_type=cls.connector_type,  # type: ignore[attr-defined]
                    version=cls.version,  # type: ignore[attr-defined]
                    family=cls.family,  # type: ignore[attr-defined]
                    limitations=list(cls.limitations),  # type: ignore[attr-defined]
                    required_permissions=list(cls.required_permissions),  # type: ignore[attr-defined]
                    config_schema=cls.config_model.model_json_schema(),  # type: ignore[attr-defined]
                    target_field=cls.target_field,  # type: ignore[attr-defined]
                    required_capabilities=sorted(cls.required_capabilities),  # type: ignore[attr-defined]
                )
            )
        return out


default_registry = Registry()
register = default_registry.register
get = default_registry.get
list_types = default_registry.list_types
