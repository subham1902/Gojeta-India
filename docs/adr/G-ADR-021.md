# G-ADR-021: v0.1 scope cut

**Status:** Accepted. Amends baseline section 15 (Definition of Done, Connector Platform v0.1).

## Decision
**v0.1** = Slice A (M2–M7) + identity/RBAC and workbench (M8) + production readiness (M9) + one RAG path (M10) + one agent path (M11) + framework mapping, remediation and retest (M12).

These move to **v0.2**:
- customer-side runner (M13)
- public SDKs, webhooks and the developer portal (M14)

Two items from the baseline's v0.1 checklist, "Customer-side runner prototype works" and "Public API contract is documented", become:
- v0.1: an OpenAPI document is generated and published in-repo; the runner job protocol is specified (not implemented)
- v0.2: runner implemented; SDKs and webhooks

## Rationale
The baseline's v0.1 checklist was most of the platform. The first paid engagements run in Gojeta Cloud against reachable staging endpoints. The runner is needed only for private-network customers, who are not the first target.
