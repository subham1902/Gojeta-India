# Architecture Decision Register

Baseline: [`../architecture/baseline-v1.0.md`](../architecture/baseline-v1.0.md), from *Gojeta Frozen Architecture & Decision Register v1.0* (17 Dec 2026). Frozen decisions are constraints: change them only via a new ADR with rationale, alternatives, impact and migration plan.

| ID | Decision | Status |
|---|---|---|
| [G-ADR-001](G-ADR-001.md) | API-first architecture | Frozen |
| [G-ADR-002](G-ADR-002.md) | Connector-based integration | Frozen |
| [G-ADR-003](G-ADR-003.md) | Hybrid deployment | Frozen |
| [G-ADR-004](G-ADR-004.md) | Shared control plane | Frozen |
| [G-ADR-005](G-ADR-005.md) | Separate execution plane | Frozen |
| [G-ADR-006](G-ADR-006.md) | Unified initial target | Frozen |
| [G-ADR-007](G-ADR-007.md) | Provider neutrality | Frozen |
| [G-ADR-008](G-ADR-008.md) | Evidence-first assurance | Frozen |
| [G-ADR-009](G-ADR-009.md) | Versioned contracts | Frozen |
| [G-ADR-010](G-ADR-010.md) | Human-authorised intrusive testing | Frozen |
| [G-ADR-011](G-ADR-011.md) | Modular monolith initially | Frozen |
| [G-ADR-012](G-ADR-012.md) | Isolated workers | Frozen |
| [G-ADR-013](G-ADR-013.md) | Services-first launch | Frozen |
| [G-ADR-014](G-ADR-014.md) | No forced migration | Frozen |

## Amendments and new decisions (after baseline)

| ID | Decision | Status |
|---|---|---|
| [G-ADR-015](G-ADR-015.md) | Vertical slice first; phases re-sequenced | Accepted |
| [G-ADR-016](G-ADR-016.md) | Methodology: detectors, repeated trials, judge models | Accepted (judge vendor open) |
| [G-ADR-017](G-ADR-017.md) | Finding review lifecycle | Accepted |
| [G-ADR-018](G-ADR-018.md) | Target safety limits and emergency stop | Accepted |
| [G-ADR-019](G-ADR-019.md) | Deadlines for open decisions | Accepted |
| [G-ADR-020](G-ADR-020.md) | Single Python package, enforced boundaries | Accepted, implemented |
| [G-ADR-021](G-ADR-021.md) | v0.1 scope cut (runner, SDKs, webhooks to v0.2) | Accepted |
| [G-ADR-022](G-ADR-022.md) | Build vs integrate test library | Decided by G-ADR-027 |
| [G-ADR-023](G-ADR-023.md) | Secret storage and key management (interim implementation) | Accepted for dev/CI by delegation; ratify before M9 |
| [G-ADR-024](G-ADR-024.md) | Job queue (Redis Streams) and job-protocol placement in `gojeta.common.jobs` | Accepted |
| [G-ADR-025](G-ADR-025.md) | Native Anthropic connector, manual live checks, metrics, web hosting | Accepted |
| [G-ADR-027](G-ADR-027.md) | Test library (hybrid, own schema; garak corpus imported) and reuse of open-source tools | Accepted provisionally (owner delegation) |
| [G-ADR-028](G-ADR-028.md) | Provisional M7–M11 decisions: object storage, evidence transport, OIDC, hosting proposal, scheduler lookup | Proposed, adopted provisionally |
| [G-ADR-029](G-ADR-029.md) | Optional adaptive attacks (PyRIT, promptfoo) with a customer-chosen attacker model, local or via API | Accepted provisionally (owner request) |

New ADRs: copy the structure above (Status, Context, Decision, Alternatives, Impact/migration), take the next number, and add a row here.

Open (not frozen; deadlines in G-ADR-019): cloud/region, identity provider, runner packaging, integrations, quotas, HA, SSO/CMK timing.
