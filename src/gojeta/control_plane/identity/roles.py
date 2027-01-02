"""Roles -> scopes (ROADMAP M8). API keys keep explicit scopes; people get them from a role."""

from typing import Literal

from gojeta.control_plane.api_keys.keys import ALL_SCOPES, KILLSWITCH_SCOPE

__all__ = ["MFA_ROLES", "ROLE_SCOPES", "Role", "scopes_for"]

Role = Literal["org_admin", "lead_assessor", "assessor", "approver", "viewer", "operator"]
ROLES: tuple[Role, ...] = (
    "org_admin", "lead_assessor", "assessor", "approver", "viewer", "operator",
)  # fmt: skip

_READ = frozenset(s for s in ALL_SCOPES if s.endswith(":read"))

ROLE_SCOPES: dict[Role, frozenset[str]] = {
    "org_admin": ALL_SCOPES - {KILLSWITCH_SCOPE},
    "lead_assessor": _READ
    | {
        "connectors:write",
        "authorisations:write",
        "systems:write",
        "assessments:write",
        "assessments:approve",
        "findings:write",
        "reports:write",
    },
    "assessor": _READ | {"systems:write", "assessments:write", "findings:write"},
    # The customer-side approver: approves assessments and authorisations and may move a
    # finding to accepted_risk (the findings service allows that one change with
    # assessments:approve alone).
    "approver": _READ | {"assessments:approve", "authorisations:write"},
    "viewer": _READ - {"audit:read"},
    # In the Gojeta organisation itself an operator can only read and use the emergency stop;
    # in a customer tenant (with a grant) an operator acts with lead_assessor scopes.
    "operator": _READ | {KILLSWITCH_SCOPE},
}
OPERATOR_TENANT_SCOPES: frozenset[str] = ROLE_SCOPES["lead_assessor"]
MFA_ROLES: frozenset[str] = frozenset({"org_admin", "lead_assessor", "approver", "operator"})


def scopes_for(role: str) -> frozenset[str]:
    by_name: dict[str, frozenset[str]] = {str(k): v for k, v in ROLE_SCOPES.items()}
    return by_name.get(role, frozenset())
