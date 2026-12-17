"""Per-request identity and tracing context, built after authentication."""

from dataclasses import dataclass
from typing import Literal

ActorType = Literal["api_key", "user", "operator", "service", "system"]


@dataclass(frozen=True)
class RequestContext:
    organisation_id: str
    actor_type: ActorType
    actor_id: str
    scopes: frozenset[str]
    request_id: str
    ip: str | None
    user_agent: str | None
