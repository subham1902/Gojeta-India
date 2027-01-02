# M5 Unified AI System Registry Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking. Tick boxes in this file as you go, and update `docs/plan/STATUS.md` at the end of each task.

**Goal:** one AI system can hold LLM, retrieval, vector-store, agent, tool and data-source components. Every change to the system or its components writes a numbered, immutable configuration snapshot and an audit event in the same transaction.

**Architecture:**
- **Schema.** Migration 0008 adds `ai_systems`, `system_components` and `system_config_versions`, with composite tenant FKs, ENABLE and FORCE RLS, and `system_config_versions` append-only.
- **Domain.** A new package `gojeta.control_plane.systems` is split into pure rules (`rules.py`: type, parent, connector-family, config and tree checks), the snapshot builder (`snapshot.py`), versioning (`versions.py`) and the use-cases (`service.py`).
- **Versioning.** Every write path locks the `ai_systems` row (`SELECT … FOR UPDATE`), changes rows, then calls `record_version`. It writes version N+1 from the database state and moves `current_config_version`, all before the request transaction commits.
- **API.** `src/gojeta/api/routes/ai_systems.py` serves baseline §8.1 "AI systems", plus component PATCH/DELETE and version reads, in the house style of the projects and connectors routes.

**Tech stack:** Python 3.13, FastAPI, Pydantic v2, SQLAlchemy 2 Core (`text()` SQL, as in the existing services), Alembic, PostgreSQL 16, pytest.

**Spec:**
- `docs/plan/ROADMAP.md` §1 (global constraints) and §3 M5
- `docs/architecture/baseline-v1.0.md` §7 (AI System / System Component / Model), §7.1, §7.2 ("prompt/configuration version"), §8.1 (AI systems), §8.3, §13 Phase 3 (ROADMAP calls it "3.0 Phase 3")
- [G-ADR-015](../../adr/G-ADR-015.md) (re-sequencing: the LLM/RAG/agent *paths* of Phase 3 are M7/M10/M11, not M5)
- [G-ADR-021](../../adr/G-ADR-021.md) (the customer-side runner is v0.2, M13)
- [G-ADR-023](../../adr/G-ADR-023.md) ("`connectors` or `systems` … hold only the `sec_…` reference")

## Global Constraints
- **Import contracts.** All five import-linter contracts stay green. The new code lives in `gojeta.control_plane.systems` and `gojeta.api.routes.ai_systems`. It needs no new contract: `gojeta.common` imports nothing from it.
- **IDs** (ROADMAP §1.2): AI system `sys`, component `cmp`, system config version `scv`. Each is `{prefix}_{26-char Crockford ULID}` from `gojeta.common.ids.new_id`.
- **Tenant tables.**
  - Each new table has `organisation_id TEXT NOT NULL REFERENCES organisations(id)`, indexed, with ENABLE and FORCE ROW LEVEL SECURITY and policy `tenant_isolation` `USING/WITH CHECK (organisation_id = current_setting('app.org_id', true))`.
  - Tenant foreign keys are composite `(organisation_id, x_id)`, as in 0006.
- **Cross-tenant access** returns 404 `NOT_FOUND` on every `/v1/ai-systems/{system_id}…` route, with a body identical to that for a missing ID. Referenced IDs in a body (`connector_id`, `parent_component_id`) that this system cannot use return one identical 422, whatever the reason (missing, other tenant, other project, other system). See Decision D8.
- **Organisation** comes only from the API key. A body `organisation_id` is rejected by `extra="forbid"` (422).
- **Envelope, pagination and errors** as ROADMAP §1.5: `limit` default 50, max 200, opaque `created_at|id` cursor, order `created_at DESC, id DESC`. Use only existing error codes; no new ones.
- **Idempotency-Key** is required on `POST /v1/ai-systems` and `POST /v1/ai-systems/{system_id}/components` (ROADMAP §1.5: "POST create"). It is not used on PATCH or DELETE (house rule since M4 Task 4: PATCH is naturally idempotent; here a repeated PATCH is a no-op and writes no version, D5).
- **Scopes:** `systems:read` for GETs, `systems:write` for writes. Both already exist in `control_plane/api_keys/keys.py`.
- **No secrets** in components, snapshots, audit details or responses. Connector configuration and credentials are never copied; a snapshot references `connector_id` only (D3).
- **Audit actions** (exact): `ai_system.created`, `ai_system.updated`, `ai_system.retired`, `ai_system.reactivated`, `system_component.created`, `system_component.updated`, `system_component.deleted`. Details carry IDs, `config_version` and changed field *names*, never field values.
- **Enumerations** (ROADMAP §1.8 and M5):
  - component type `llm, retriever, vector_store, agent, tool, data_source`
  - environment `staging, production`
  - system status `active, retired`
  - execution location `cloud, runner` (DB), `cloud` only at the API until M13 (D9)
- **Limits:**
  - `name` 1–200 chars
  - `description` ≤ 2000 chars
  - `owner_contact` ≤ 320 chars
  - `model_provider`, `model_name`, `model_version` ≤ 200 chars each
  - component `config` ≤ 16 KiB (compact JSON, UTF-8) and nesting depth ≤ 8
  - ≤ 50 components per system
  - component tree depth ≤ 5
  - no NUL character in any string, JSON keys and values included

## Decisions (each binding for this milestone)
- **D1. Component types follow ROADMAP §1.8: `llm, retriever, vector_store, agent, tool, data_source`.**
  - The baseline (§7) names "LLM, retrieval, agent, tool and data components" and does not enumerate values. §1.8 is the roadmap's fixed list and is consistent with it.
  - Gap noted: `vector_store` is a ROADMAP refinement of "retrieval" and does not appear in the baseline. No conflict, so it is kept.
  - `component_type` is **immutable** after create. `ComponentUpdate` has no such field, so sending it gives 422. Changing the type would silently invalidate the parent rules for its children; a different type is a new component.
- **D2. Parent rules** (ROADMAP fixes only "tool needs an agent parent"; the rest is this plan's choice, kept minimal):

  | child type | allowed parent types (`None` = root) |
  |---|---|
  | `llm` | `None`, `agent` |
  | `retriever` | `None`, `agent` |
  | `vector_store` | `None`, `retriever` |
  | `data_source` | `None`, `retriever`, `agent` |
  | `agent` | `None`, `agent` (sub-agent) |
  | `tool` | `agent` (required) |

  - The parent must be in the same system. This is enforced in the DB by the composite FK `(organisation_id, system_id, parent_component_id) → system_components(organisation_id, system_id, id)` and in the service by D8.
  - There are no cycles: a PATCH may not set the parent to the component itself or one of its descendants.
  - Tree depth is at most 5 (a root has depth 1), counting the moved component's whole subtree.
  - Deleting a component that has children gives 409 `CONFLICT` (FK `ON DELETE RESTRICT`). Children must be removed or re-parented first, so a tool can never be orphaned.
- **D3. What a snapshot holds.**
  - `snapshot = {"schema": 1, "system": {...}, "components": [...]}`, built from an explicit allow-list, not `model_dump()`, so a future column is never snapshotted by accident.
  - `system` has exactly `id, project_id, name, description, environment, owner_contact, status`.
  - Each component has exactly `id, component_type, name, connector_id, parent_component_id, model_provider, model_name, model_version, config, in_scope, execution_location, runner_id`. Components are sorted by `id`.
  - Left out: timestamps, `organisation_id` and `current_config_version`, so two identical configurations produce equal snapshots. **Connector config and credential references are never read or copied.**
  - Component `config` is customer configuration (for example M6's `test_markers.system_prompt_marker`), not a secret store. Any key, at any depth, whose lower-cased name equals or ends in `_` + one of `secret, password, passwd, api_key, apikey, token, access_token, credential, credentials, authorization, private_key` is rejected with 422. The path is named; the value is never echoed. This is a guardrail on key names only, and it is documented as such. Credentials belong on a connector (G-ADR-023).
- **D4. Version numbers are serialised by a row lock on `ai_systems`.**
  - Every write path first runs `SELECT … FROM ai_systems WHERE id AND organisation_id FOR UPDATE`, then writes `current_config_version + 1`.
  - `UNIQUE (system_id, version)` (ROADMAP) is the backstop. `UNIQUE (organisation_id, system_id, version)` is the composite FK target.
  - A deferred FK `ai_systems (organisation_id, id, current_config_version) → system_config_versions (organisation_id, system_id, version) DEFERRABLE INITIALLY DEFERRED` makes "current version row exists" true at every commit. Create inserts the system with version 1 and then its version row in the same transaction.
  - Versions start at 1 (system created) and never skip.
- **D5. A no-op write is not a change.**
  - A PATCH whose every supplied field equals the current value returns 200 with the current resource, writes no row, no version and no audit event.
  - A spurious version would make M6 approvals fail with `SYSTEM_CHANGED_SINCE_APPROVAL` for nothing. It would also break the "PATCH is naturally idempotent" rule that exempts PATCH from Idempotency-Key.
- **D6. Optimistic concurrency / `If-Match`: not in M5.**
  - Neither the baseline (§8) nor ROADMAP asks for it, and no existing route uses ETags.
  - Writes are serialised by D4, and responses expose `current_config_version` so clients can detect change. M6 pins `system_config_version` on approval, which is the concurrency check that matters (ROADMAP M6).
- **D7. No DELETE for AI systems; retire instead.**
  - Baseline §8.1 and ROADMAP M5 list no `DELETE /v1/ai-systems/{id}`. Retiring is `PATCH {"status": "retired"}`, which is versioned and audited as `ai_system.retired`. The app role has no DELETE grant on `ai_systems` or `system_config_versions`, so history and later assessment references survive.
  - A retired system rejects every component write and every PATCH except `{"status": "active"}` with 409 `INVALID_STATE_TRANSITION`. Re-activation is versioned and audited as `ai_system.reactivated`.
  - Name uniqueness covers active systems only: `UNIQUE (organisation_id, project_id, name) WHERE status = 'active'`. Re-activating into a taken name gives 409 `CONFLICT`.
  - **Component DELETE is a hard delete.** The removed definition survives in earlier snapshots, and nothing references components in M5 (see Open question 2 for M6).
- **D8. Referenced IDs.**
  - `project_id` on system create: a missing or other-tenant project gives 404 "Project not found." (same as `POST /v1/connectors`).
  - `connector_id` must name a connector in the same organisation, in the system's project, not `revoked`, whose `family` fits the component type. The mapping:
    - `llm` → `llm`
    - `retriever`, `vector_store`, `data_source` → `rag`
    - `agent`, `tool` → `agent`
  - A missing, other-tenant, other-project or revoked connector gives **one identical** 422 `VALIDATION_FAILED` with `details.errors = [{"loc": ["body", "connector_id"], "msg": "connector_id must reference a usable connector in this system's project"}]`, so the response never reveals that an ID exists elsewhere (ROADMAP §6 item 5).
  - A family mismatch gives 422 with `msg` `"connector family does not fit component_type"`. This message is only reachable for a connector the caller can already see.
  - `parent_component_id` not in this system (missing, other system, other tenant) gives one identical 422: `{"loc": ["body", "parent_component_id"], "msg": "parent_component_id must reference a component of this system"}`.
  - A component ID in the path that belongs to another system, even of the same org, gives 404.
- **D9. `execution_location = 'runner'` is rejected until M13.**
  - Runners and their registration are M13 (v0.2, G-ADR-021); there is no `runners` table.
  - The columns exist now, as ROADMAP lists them: CHECKs `execution_location IN ('cloud','runner')`, `runner_id IS NULL OR execution_location = 'runner'`, and `runner_id ~ '^run_[0-9A-HJKMNP-TV-Z]{26}$'`. There is no FK until M13.
  - The API answers `execution_location: "runner"` or any non-null `runner_id` with 422: `{"loc": ["body", "execution_location"], "msg": "runner execution is not available yet"}` (or `loc` `runner_id`). This stops users configuring components that M6 cannot execute. See Open question 3.
- **D10. Change summaries are server-generated** (the client cannot supply one). The exact strings:
  - `"system created"`
  - `"system updated: <sorted fields, comma-space>"`
  - `"component <cmp_id> added"`
  - `"component <cmp_id> updated: <sorted fields>"`
  - `"component <cmp_id> removed"`

  `created_by` is `ctx.actor_id`.

## Owner decisions (1 Jan 2027)
The owner accepted all three recommendations below. They are binding for M5 (and items 1–2 carry into M6).
1. **Connector edits do not bump system versions.** Because snapshots reference `connector_id` only (D3, secrets rule), changing a linked connector's `base_url` or `model` leaves the system version unchanged, so M6's `SYSTEM_CHANGED_SINCE_APPROVAL` would not fire. *Recommendation:* keep M5 as planned, and have M6 also pin each in-scope connector's `updated_at` (or a SHA-256 of its non-secret config) at approval and compare it on execute.
2. **Component hard delete vs M6 references.** M6 `test_executions.component_id` and M7 `findings.component_id` will point at components. *Recommendation:* hard delete in M5 (D7). M6 adds those FKs `ON DELETE RESTRICT`, so deleting a component with executions becomes 409 `CONFLICT` (retire the system instead). Alternatively, if the owner prefers, add a soft-delete column in M6.
3. **`execution_location='runner'` and `runner_id` appear in ROADMAP M5, but G-ADR-021 moves the runner to v0.2.** *Recommendation:* keep the columns and DB checks, and reject `runner` at the API until M13 (D9). The alternative is to accept and store it, then skip such components in M6 with a recorded limitation.

## Pre-flight review amendments (binding; override task text where they differ)
- **A1 (Task 1, 3):** version rows take `created_at = clock_timestamp()` written after the `ai_systems` row lock, not `DEFAULT now()`, so concurrent writes list in order.
- **A2 (Task 2):** `check_config` walks iteratively (no recursion), rejects NaN/±inf, lone surrogates, NUL and nesting deeper than the plan's limit with 422 naming the path, before measuring size.
- **A3 (Task 3, 4):** each task that adds or changes endpoints regenerates and commits `docs/api/openapi.json` so the drift test passes at every commit.
- **A4 (Task 2, 3):** no-op detection compares config by canonical JSON (sorted keys, no whitespace, type-preserving), so `1`, `1.0` and `true` differ.
- **A5 (Task 3, 4):** system PATCH checks no-op first (a no-op on a retired system returns 200 unchanged); component writes on a retired system return 409 before any other check.
- **A6 (Task 3, 4):** a NUL or malformed ID in a path returns 404; in a query parameter or body returns 422; never 500. Tests for each.
- **A7 (Task 3):** rename collisions and reactivation conflicts return 409 via a savepoint, with tests; the version and audit rows stay unchanged.
- **A8 (Task 3, 4):** audit rows use `resource_type` `ai_system` / `system_component` and the object's own ID; component rows also carry `system_id` in details.
- **A9 (Task 3, 4):** 404 bodies are identical for foreign and missing objects on the same route; components use the message "Component not found."
- **A10 (Task 2):** the parent-matrix and snapshot-key tests use literal tables in the test file, not the code's own constants.
- **A11 (Task 4, 5):** connector-based tests override `get_secret_store` and `get_redis` the way the connectors cross-tenant test does.
- **A12 (Task 5):** the secret test checks the planted credential everywhere, and `base_url` only in AI-system responses, version snapshots and audit details (connector responses legitimately return it).
- **A13 (Task 5):** Task 5 updates AGENTS.md §8 (overwrite) and STATUS; the owner decisions are closed.
- **A14 (all):** don't copy migration 0006's `REVOKE DELETE` onto components (hard delete is allowed); set up multi-row test fixtures in one transaction; row mappers live in `versions.py`; sensitive-key matching treats `-` as `_` (record as a deviation); keep the audit redaction list separate from the config rule; the API has 10 endpoints.

## Review Focus
1. **Two writers on one system at once.** Parallel component creates or PATCHes must produce consecutive versions with no gap, no duplicate and no 5xx. Test: `test_concurrent_component_writes_get_consecutive_versions` (Task 4).
2. **Probing another tenant through body IDs.** A connector or parent ID from another tenant, another project or nowhere must produce byte-identical 422 bodies (request ID aside). Test: `test_unusable_connector_ids_are_indistinguishable` (Task 4).
3. **A secret reaching a snapshot.** A planted connector credential, the connector's `base_url`, or a `{"api_key": …}` nested in component config must never appear in any version snapshot, audit row or response. Tests: `test_snapshot_never_contains_connector_config_or_credential` (Task 5), `test_sensitive_config_keys_rejected` (Task 2).
4. **Re-parenting that breaks the tree.** PATCHing a parent to a descendant (cycle), moving a subtree past depth 5, setting a tool's parent to null, or deleting an agent that still has tools must each fail and leave the version unchanged. Tests: `test_parent_patch_cannot_create_cycle_or_orphan_tool`, `test_delete_component_with_children_is_409` (Task 4).
5. **A NUL character in free-form config.** PostgreSQL `jsonb` rejects `\u0000`, which would surface as a 500. It must be a 422 naming the path. Test: `test_config_with_nul_is_422` (Task 2 unit, Task 4 API).
6. **A failed write leaving half a version.** A rejected or conflicting write (duplicate component name, 409) must leave `current_config_version`, the version rows and the audit rows unchanged. Test: `test_failed_component_write_leaves_no_version_or_audit` (Task 4).
7. **A no-op PATCH producing a version.** Same values must not bump (D5). Test: `test_noop_patch_does_not_bump_version` (Task 3).

---

## File Structure

| File | Responsibility |
|---|---|
| `infrastructure/migrations/versions/0008_ai_system_registry.py` | the three tables, checks, composite and deferred FKs, indexes, RLS, grants, append-only trigger on versions |
| `src/gojeta/control_plane/systems/__init__.py` | package marker |
| `src/gojeta/control_plane/systems/rules.py` | pure checks: types, parents, connector families, config, tree shape; `RuleViolation` |
| `src/gojeta/control_plane/systems/models.py` | Pydantic request and response models and the literal types |
| `src/gojeta/control_plane/systems/snapshot.py` | `build_snapshot` (allow-listed) |
| `src/gojeta/control_plane/systems/versions.py` | `lock_system`, `record_version`, `list_versions`, `get_version` |
| `src/gojeta/control_plane/systems/service.py` | system and component use-cases (callers own the transaction) |
| `src/gojeta/api/routes/ai_systems.py` | the 11 endpoints |
| `src/gojeta/api/app.py` (modify) | include the router |
| `tests/conftest.py` (modify) | add `/v1/ai-systems` to `_IDEMPOTENT_POSTS`; add `("/v1/ai-systems/", ("/components",))` to `_IDEMPOTENT_ACTIONS` |
| `tests/unit/test_system_rules.py`, `tests/unit/test_system_snapshot.py` | pure-logic tests |
| `tests/integration/test_system_registry_schema.py` | DB-level invariants |
| `tests/integration/test_ai_systems_api.py`, `tests/integration/test_system_components_api.py` | API behaviour |
| `tests/tenant_isolation/test_ai_systems_cross_tenant.py`; `test_rls_coverage.py` (modify) | 404 on every route; RLS coverage |
| `tests/security/test_system_snapshot_secrets.py` | planted-secret scan over snapshots, audit rows and responses |
| `tests/end_to_end/test_m5_registry_round_trip.py` | exit criterion |
| `tests/contract/test_openapi_snapshot.py` (modify), `docs/api/openapi.json` (regenerate) | M5 paths present; snapshot in sync |

---

### Task 1: Migration 0008 and DB invariants

**Files:**
- Create: `infrastructure/migrations/versions/0008_ai_system_registry.py`, `tests/integration/test_system_registry_schema.py`
- Modify: `tests/tenant_isolation/test_rls_coverage.py` (expect `ai_systems`, `system_components`, `system_config_versions`)

**Interfaces:**
- Produces (tables; later tasks query them with `text()` SQL):
  - **`ai_systems`**:
    - Columns: `id TEXT PK`, `organisation_id`, `project_id TEXT NOT NULL`, `name TEXT NOT NULL`, `description TEXT NULL`, `environment TEXT NOT NULL`, `owner_contact TEXT NULL`, `status TEXT NOT NULL DEFAULT 'active'`, `current_config_version INT NOT NULL`, `created_at`, `updated_at` (`TIMESTAMPTZ DEFAULT now()`).
    - Constraints: `UNIQUE (organisation_id, id)`; FK `(organisation_id, project_id) → projects`; CHECK `environment IN ('staging','production')`, `status IN ('active','retired')`, `current_config_version >= 1`.
    - Unique index `ai_systems_org_project_name_active_key ON (organisation_id, project_id, name) WHERE status = 'active'`.
    - Indexes `(organisation_id)` and `(organisation_id, project_id, created_at DESC, id DESC)`.
  - **`system_components`**:
    - Columns: the ROADMAP list, with `model_*` as `TEXT NULL`, `config JSONB NOT NULL DEFAULT '{}'`, `in_scope BOOLEAN NOT NULL DEFAULT true`, `execution_location TEXT NOT NULL DEFAULT 'cloud'`, `runner_id TEXT NULL`.
    - Constraints: `UNIQUE (organisation_id, system_id, id)`; `UNIQUE (organisation_id, system_id, name)`; FK `(organisation_id, system_id) → ai_systems`; FK `(organisation_id, connector_id) → connectors(organisation_id, id)`; FK `(organisation_id, system_id, parent_component_id) → system_components(organisation_id, system_id, id) ON DELETE RESTRICT`.
    - CHECKs: `component_type IN (six values)`, `parent_component_id IS NULL OR parent_component_id <> id`, and the three D9 checks.
    - Indexes `(organisation_id)` and `(organisation_id, system_id, created_at DESC, id DESC)`.
  - **`system_config_versions`**:
    - Columns: `id TEXT PK`, `organisation_id`, `system_id TEXT NOT NULL`, `version INT NOT NULL`, `snapshot JSONB NOT NULL`, `change_summary TEXT NOT NULL`, `created_by TEXT NOT NULL`, `created_at`.
    - Constraints: `UNIQUE (system_id, version)`; `UNIQUE (organisation_id, system_id, version)`; FK `(organisation_id, system_id) → ai_systems`; CHECK `version >= 1`.
    - Index `(organisation_id, system_id, created_at DESC, id DESC)`.
  - After the three tables are created: `ALTER TABLE ai_systems ADD CONSTRAINT ai_systems_current_version_fk FOREIGN KEY (organisation_id, id, current_config_version) REFERENCES system_config_versions (organisation_id, system_id, version) DEFERRABLE INITIALLY DEFERRED`.
  - RLS: ENABLE, FORCE and `tenant_isolation` on all three tables (the 0006 loop).
  - Grants:
    - `REVOKE DELETE ON ai_systems FROM gojeta_app`
    - `REVOKE UPDATE, DELETE ON system_config_versions FROM gojeta_app`
    - trigger `system_config_versions_append_only BEFORE UPDATE OR DELETE … EXECUTE FUNCTION forbid_mutation()` (the function exists since 0002)
    - `system_components` keeps full DML (D7: hard delete)
  - Downgrade: drop the trigger, then `ai_systems_current_version_fk`, then the tables in the order versions, components, systems.

- [x] **Step 1: Write the failing tests** in `tests/integration/test_system_registry_schema.py`. Run the SQL as `gojeta_app` via `tenant_transaction(org, engine=…)`; use the `owner_sql` helper only for setup.

```python
def test_app_role_cannot_update_or_delete_config_versions(...):
    # UPDATE system_config_versions SET change_summary='x' -> raises (insufficient_privilege)
    # DELETE FROM system_config_versions -> raises
def test_app_role_cannot_delete_ai_systems(...):        # DELETE FROM ai_systems -> permission error
def test_system_without_version_row_cannot_commit(...): # INSERT ai_systems(current_config_version=1) alone
    # -> IntegrityError at COMMIT (deferred FK); with the version row in the same tx -> commits
def test_parent_must_be_in_same_system_at_db_level(...): # parent_component_id from system B on a
    # component of system A -> IntegrityError (composite FK)
def test_component_checks(...):  # component_type='planner' -> CheckViolation;
    # execution_location='edge' -> CheckViolation; runner_id='run_…' with 'cloud' -> CheckViolation;
    # runner_id='bad' with 'runner' -> CheckViolation; parent_component_id = id -> CheckViolation
def test_delete_parent_with_children_is_restricted(...): # DELETE agent row with a tool child -> IntegrityError
```

  Also extend `test_rls_enabled_and_forced_on_every_tenant_table` with the three names.
- [x] **Step 2: Run** `pytest tests/integration/test_system_registry_schema.py tests/tenant_isolation/test_rls_coverage.py -v`. Expected: FAIL (tables missing).
- [x] **Step 3: Implement** the migration (revision `"0008"`, down_revision `"0007"`), following 0006's helpers `_org()` and `_ts()`.
- [x] **Step 4: Run** the same tests, plus `alembic upgrade head && alembic downgrade base && alembic upgrade head`. Expected: PASS, head `0008`.
- [x] **Step 5: Commit** `M5.1: migration 0008 ai system registry`

---

### Task 2: Pure rules and snapshot builder

**Files:**
- Create: `src/gojeta/control_plane/systems/{__init__,rules,models,snapshot}.py`, `tests/unit/test_system_rules.py`, `tests/unit/test_system_snapshot.py`

**Interfaces:**
- **`rules.py`** (imports nothing from `gojeta` except typing helpers):
  - `ComponentType = Literal["llm","retriever","vector_store","agent","tool","data_source"]`
  - `COMPONENT_TYPES: tuple[ComponentType, ...]` (in that order)
  - `ALLOWED_PARENTS: Mapping[ComponentType, frozenset[ComponentType | None]]`: the D2 table
  - `CONNECTOR_FAMILIES: Mapping[ComponentType, frozenset[str]]`: the D8 mapping
  - `SENSITIVE_KEY_NAMES: tuple[str, ...]`: the D3 list
  - Constants `MAX_DEPTH = 5`, `MAX_COMPONENTS = 50`, `MAX_CONFIG_BYTES = 16 * 1024`, `MAX_CONFIG_NESTING = 8`
  - `class RuleViolation(Exception)` with `loc: tuple[str | int, ...]` and `msg: str` (a constant message, never a value)
  - `check_parent(child: ComponentType, parent: ComponentType | None) -> None`
  - `check_connector_family(component_type: ComponentType, family: str) -> None`
  - `check_config(config: Mapping[str, Any]) -> None`, which raises for:
    - size over `MAX_CONFIG_BYTES` (`json.dumps(…, separators=(",",":"), ensure_ascii=False)`)
    - nesting over 8
    - a NUL in any key or string value (`loc` is the path)
    - a sensitive key name (`loc` is the path)
  - `check_placement(parents: Mapping[str, str | None], component_id: str, new_parent_id: str | None) -> None`. `parents` maps every component of the system (including `component_id` if it exists) to its parent. It raises `RuleViolation(("body","parent_component_id"), …)` when `new_parent_id` is `component_id` or one of its descendants (`"would create a cycle"`), or when `depth(new_parent) + height(subtree of component_id) > MAX_DEPTH` (`"component tree too deep"`).
- **`models.py`:**
  - `Environment = Literal["staging","production"]`, `SystemStatus = Literal["active","retired"]`, `ExecutionLocation = Literal["cloud","runner"]`
  - `AiSystemCreate(project_id: str, name: str, description: str | None = None, environment: Environment, owner_contact: str | None = None)`
  - `AiSystemUpdate(name?, description?, environment?, owner_contact?, status?)`: at least one field. `name`, `environment` and `status` must not be null.
  - `AiSystemOut(id, organisation_id, project_id, name, description, environment, owner_contact, status, current_config_version: int, created_at, updated_at)`
  - `ComponentCreate(component_type: ComponentType, name: str, connector_id: str | None = None, parent_component_id: str | None = None, model_provider: str | None = None, model_name: str | None = None, model_version: str | None = None, config: dict[str, Any] = {}, in_scope: bool = True, execution_location: ExecutionLocation = "cloud", runner_id: str | None = None)`
  - `ComponentUpdate`: the same fields minus `component_type`, all optional, at least one. `name`, `config`, `in_scope` and `execution_location` must not be null.
  - `ComponentOut`: every column.
  - `ConfigVersionSummary(id, system_id, version: int, change_summary, created_by, created_at)` and `ConfigVersionOut(ConfigVersionSummary)` plus `snapshot: dict[str, Any]`.
  - All inputs use `extra="forbid"`, the length limits from Global Constraints, and NUL checks on strings (the projects `_clean_name` pattern).
- **`snapshot.py`:** `SNAPSHOT_SCHEMA = 1`; `SYSTEM_KEYS` and `COMPONENT_KEYS` (tuples, the D3 lists); `build_snapshot(system: AiSystemOut, components: Sequence[ComponentOut]) -> dict[str, Any]`.

- [x] **Step 1: Write the failing tests**

```python
# tests/unit/test_system_rules.py
def test_parent_matrix_is_exact():          # all 6 x 7 (incl. None) cells vs ALLOWED_PARENTS; tool+None raises
def test_connector_family_mapping():        # llm/llm ok; retriever/llm raises; tool/agent ok
def test_sensitive_config_keys_rejected():  # {"api_key": "x"}, {"a": {"Client_Secret": 1}}, {"x": [{"token": 1}]}
    # -> RuleViolation with loc == ("body","config","a","Client_Secret") etc.; str(exc) has no value
    # {"max_tokens": 5, "token_budget": 1, "system_prompt_marker": "m"} -> ok
def test_config_with_nul_is_422():          # {"a\x00": 1} and {"a": "b\x00"} -> RuleViolation naming the path
def test_config_size_and_nesting_limits():  # 16 KiB + 1 byte -> raises; exactly 16 KiB ok; depth 9 raises
def test_placement_rejects_cycle_self_and_depth():
    parents = {"a": None, "b": "a", "c": "b"}
    # check_placement(parents, "a", "c") -> cycle; ("a", "a") -> cycle
    # chain of 5 then placing a new node under the 5th -> too deep; moving a 2-deep subtree under depth 4 -> too deep
# tests/unit/test_system_snapshot.py
def test_snapshot_keys_are_exactly_the_allow_list():  # set(snap["system"]) == set(SYSTEM_KEYS); each component likewise
def test_snapshot_is_order_independent_and_excludes_timestamps():
    # same components in different order -> equal; differing updated_at -> equal; schema == 1
```

- [x] **Step 2: Run** `pytest tests/unit/test_system_rules.py tests/unit/test_system_snapshot.py -v`. Expected: FAIL (module missing).
- [x] **Step 3: Implement** `rules.py`, `models.py` and `snapshot.py` with the signatures above.
- [x] **Step 4: Run** the same tests, plus `mypy` and `lint-imports`. Expected: PASS.
- [x] **Step 5: Commit** `M5.2: registry rules and snapshot builder`

---

### Task 3: Systems service, versioning and system/version endpoints

**Files:**
- Create: `src/gojeta/control_plane/systems/{versions,service}.py`, `src/gojeta/api/routes/ai_systems.py`, `tests/integration/test_ai_systems_api.py`, `tests/tenant_isolation/test_ai_systems_cross_tenant.py`
- Modify: `src/gojeta/api/app.py`, `tests/conftest.py` (`_IDEMPOTENT_POSTS`, `_IDEMPOTENT_ACTIONS`)

**Interfaces:**
- Consumes: the Task 1 tables; `models`, `snapshot` and `rules` from Task 2; `record_audit`; `Page`, `encode_cursor`, `decode_cursor`; `ApiError` and `ErrorCode`.
- **`versions.py`:**
  - `lock_system(conn: Connection, ctx: RequestContext, system_id: str) -> AiSystemOut`: `FOR UPDATE`; raises 404 `"AI system not found."`.
  - `record_version(conn, ctx, system_id: str, *, base_version: int, change_summary: str) -> int`:
    - reads the system and all its components in this transaction
    - inserts `scv_…` with `version = base_version + 1` and `build_snapshot(...)`
    - runs `UPDATE ai_systems SET current_config_version = :v, updated_at = now()`
    - returns the new version
    - Used for creates with `base_version=0`.
  - `list_versions(conn, ctx, system_id, *, limit: int, cursor: str | None) -> Page[ConfigVersionSummary]`: 404 if the system is not visible.
  - `get_version(conn, ctx, system_id, version: int) -> ConfigVersionOut`: 404 `"Version not found."` if the system is not visible or the version does not exist.
- **`service.py`** (this task):
  - `create_system(conn, ctx, body: AiSystemCreate) -> AiSystemOut`:
    - 404 if the project is not visible; 409 `CONFLICT` on a duplicate active name (savepoint plus `IntegrityError`, the projects pattern)
    - inserts with `current_config_version = 1`, then `record_version(base_version=0, change_summary="system created")`
    - audits `ai_system.created` with details `{"project_id", "config_version": 1}`
  - `get_system(conn, ctx, system_id) -> AiSystemOut`
  - `list_systems(conn, ctx, *, project_id: str | None, status: SystemStatus | None, limit: int, cursor: str | None) -> Page[AiSystemOut]`
  - `update_system(conn, ctx, system_id, patch: AiSystemUpdate) -> AiSystemOut`:
    - `lock_system`, then computes the changed fields (D5: none → return current)
    - retired and the patch is not exactly `{"status": "active"}` → 409 `INVALID_STATE_TRANSITION`
    - update, then `record_version(change_summary="system updated: …")`
    - audit action: `ai_system.retired` when status becomes retired, `ai_system.reactivated` when it becomes active, else `ai_system.updated`; details `{"fields": [...], "config_version": n}`
- **Routes** (prefix `/v1/ai-systems`, tag `ai-systems`):
  - `POST ""` → 201 (`Writer`, `Idem`, `Tx`, `run_once`)
  - `GET ""` with `?project_id=&status=` plus `PageParams`
  - `GET /{system_id}`
  - `PATCH /{system_id}` → 200
  - `GET /{system_id}/versions` (paginated)
  - `GET /{system_id}/versions/{version}` (`version: int = Path(ge=1)`)
  - Dependency order as enforced by `tests/unit/test_route_dependencies.py`: scope, then `Idem`, then `Tx`.

- [x] **Step 1: Write the failing tests**

```python
# tests/integration/test_ai_systems_api.py
def test_create_system_writes_version_1_and_audit(api, mint_org):
    # 201; data.status == "active"; data.current_config_version == 1
    # GET /versions -> [{"version": 1, "change_summary": "system created", "created_by": <key id>}]
    # GET /versions/1 -> snapshot == {"schema": 1, "system": {...7 keys...}, "components": []}
    # audit actions for resource_id == ["ai_system.created"]
def test_create_requires_idempotency_key(bare_api, mint_org):   # 400 BAD_REQUEST, no row created
def test_other_tenants_project_is_404_on_create(api, mint_org)  # body == missing-project body
def test_patch_bumps_version_and_audits(api, mint_org):
    # PATCH {"description": "d"} -> current_config_version == 2; version 2 summary "system updated: description"
def test_noop_patch_does_not_bump_version(api, mint_org):
    # PATCH with the current name -> 200, version still 1, one version row, no ai_system.updated audit
def test_retire_and_reactivate(api, mint_org):
    # PATCH status=retired -> v2, audit ai_system.retired; PATCH {"name": "x"} -> 409 INVALID_STATE_TRANSITION
    # PATCH status=active -> v3, audit ai_system.reactivated
def test_duplicate_active_name_is_409_and_retired_name_is_reusable(api, mint_org)
def test_no_delete_route_on_ai_system(api, mint_org):  # DELETE /v1/ai-systems/{id} -> 405
def test_list_filters_and_paginates(api, mint_org):    # project_id and status filters; 3 items limit=2 -> next_cursor then null
def test_version_not_found_is_404_and_bad_version_is_422(api, mint_org)  # /versions/99 -> 404; /versions/0 -> 422
def test_scopes(api, mint_org):  # systems:read cannot POST/PATCH (403); systems:write cannot GET (403); none -> 401
# tests/tenant_isolation/test_ai_systems_cross_tenant.py
def test_cross_tenant_system_is_404(api, mint_org):
    # for sid in (b_sid, "sys_01ZZZZZZZZZZZZZZZZZZZZZZZZ"): GET, PATCH, GET /versions, GET /versions/1
    #   -> all 404, identical error bodies, b_sid not in the body
    # GET /v1/ai-systems (and ?project_id=<b project>) as A -> []
    # B's system unchanged (version 1, one audit row)
```
- [x] **Step 2: Run** `pytest tests/integration/test_ai_systems_api.py tests/tenant_isolation/test_ai_systems_cross_tenant.py -v`. Expected: FAIL (404 route missing).
- [x] **Step 3: Implement** `versions.py`, the system functions in `service.py`, the routes, and the router and conftest changes.
- [x] **Step 4: Run** the new tests, `tests/unit/test_route_dependencies.py` and `tests/tenant_isolation`. Expected: PASS.
- [x] **Step 5: Commit** `M5.3: ai systems, versioning and version endpoints`

---

### Task 4: Components service and endpoints

**Files:**
- Modify: `src/gojeta/control_plane/systems/service.py`, `src/gojeta/api/routes/ai_systems.py`, `tests/tenant_isolation/test_ai_systems_cross_tenant.py` (add the component-route test below)
- Create: `tests/integration/test_system_components_api.py`

**Interfaces:**
- Consumes: `lock_system` and `record_version` (Task 3); `rules.*` (Task 2).
- **`service.py`** (this task). Every function starts with `lock_system`, and a retired system gives 409 `INVALID_STATE_TRANSITION`. A `RuleViolation` maps to 422 `VALIDATION_FAILED` with `details.errors=[{"loc": list(v.loc), "msg": v.msg}]`.
  - `list_components(conn, ctx, system_id, *, limit: int, cursor: str | None) -> Page[ComponentOut]` (404 if the system is not visible; no lock needed).
  - `create_component(conn, ctx, system_id, body: ComponentCreate) -> ComponentOut`:
    1. D9 runner check
    2. `check_config`
    3. count ≥ `MAX_COMPONENTS` → 422 `loc ["body"]`, `msg` `"too many components"`
    4. parent lookup (D8), then `check_parent` and `check_placement`
    5. connector lookup (D8: `SELECT project_id, family, status FROM connectors WHERE id AND organisation_id`), then `check_connector_family`
    6. insert under a savepoint (duplicate name → 409 `CONFLICT`)
    7. `record_version(change_summary=f"component {id} added")`
    8. audit `system_component.created` with `{"system_id", "component_type", "config_version"}`
  - `update_component(conn, ctx, system_id, component_id, patch: ComponentUpdate) -> ComponentOut`:
    - 404 if the component is not in this system
    - D5 no-op → return current
    - the same checks for each changed field; a changed parent runs `check_parent` with the existing `component_type` plus `check_placement`
    - then update, `record_version` and audit `system_component.updated` with `{"system_id", "fields", "config_version"}`
  - `delete_component(conn, ctx, system_id, component_id) -> None`:
    - 404 if not in this system; has children → 409 `CONFLICT` `"Remove or re-parent this component's children first."` (checked before DELETE; FK RESTRICT is the backstop)
    - then `record_version(change_summary=f"component {id} removed")` and audit `system_component.deleted`
- **Routes:**
  - `GET /{system_id}/components` (paginated)
  - `POST /{system_id}/components` → 201 (`Idem`)
  - `PATCH /{system_id}/components/{component_id}` → 200
  - `DELETE /{system_id}/components/{component_id}` → 204, no body

- [x] **Step 1: Write the failing tests** (`tests/integration/test_system_components_api.py`; an active `llm.openai_compatible` connector is not needed, a `draft` one is usable)

```python
def test_component_crud_bumps_version_and_audits(api, mint_org):
    # POST llm (with connector) -> v2; PATCH config -> v3 ("component cmp_… updated: config"); DELETE -> 204, v4
    # audit actions == [ai_system.created, system_component.created, .updated, .deleted]
    # GET /versions/3 snapshot component has connector_id and no connector config keys
def test_tool_requires_agent_parent(api, mint_org):  # tool w/o parent -> 422 loc parent_component_id;
    # tool under llm -> 422; tool under agent -> 201
def test_parent_patch_cannot_create_cycle_or_orphan_tool(api, mint_org):
    # agents A > B; PATCH A.parent=B -> 422 "would create a cycle"; PATCH tool.parent=null -> 422;
    # chain to depth 5 then one more -> 422 "component tree too deep"; version unchanged after each
def test_delete_component_with_children_is_409(api, mint_org)  # agent with tool -> 409 CONFLICT; version unchanged
def test_parent_from_other_system_is_422(api, mint_org)        # body identical to a missing parent id
def test_connector_from_other_project_is_422(api, mint_org)    # ROADMAP M5 test
def test_unusable_connector_ids_are_indistinguishable(api, mint_org):
    # other tenant's connector, other project's connector, revoked connector, "con_01ZZZ…" ->
    # status 422 and json()["error"] identical for all four
def test_connector_family_mismatch_is_422(api, mint_org)       # retriever + llm connector
def test_runner_execution_is_rejected_until_m13(api, mint_org) # execution_location "runner" -> 422; runner_id set -> 422
def test_component_type_is_immutable(api, mint_org)            # PATCH {"component_type": "agent"} -> 422
def test_config_with_nul_is_422(api, mint_org)                 # not 500; loc names the path
def test_sensitive_config_key_is_422_without_echo(api, mint_org)  # planted value absent from response body
def test_component_limit_is_50(api, mint_org)                  # 51st -> 422
def test_failed_component_write_leaves_no_version_or_audit(api, mint_org):
    # duplicate name -> 409; current_config_version, version count, audit count unchanged
def test_retired_system_rejects_component_writes(api, mint_org)   # POST/PATCH/DELETE -> 409 INVALID_STATE_TRANSITION
def test_component_of_other_system_in_path_is_404(api, mint_org)
def test_concurrent_component_writes_get_consecutive_versions(api, mint_org):
    # ThreadPoolExecutor(8): 8 POSTs with distinct names -> all 201; GET /versions -> [9..1], no gaps;
    # system.current_config_version == 9
# tests/tenant_isolation/test_ai_systems_cross_tenant.py
def test_cross_tenant_component_routes_are_404(api, mint_org):
    # for sid in (b_sid, missing sys id): GET and POST /components, PATCH and DELETE /components/<b_cid>
    #   -> all 404 with the same body as test_cross_tenant_system_is_404
    # A using its own sid with B's component id in the path -> 404; B's component and version unchanged
```

- [x] **Step 2: Run** `pytest tests/integration/test_system_components_api.py tests/tenant_isolation/test_ai_systems_cross_tenant.py -v`. Expected: FAIL.
- [x] **Step 3: Implement** the component functions and routes.
- [x] **Step 4: Run** the new tests, `tests/tenant_isolation` and `tests/unit`. Expected: PASS.
- [x] **Step 5: Commit** `M5.4: system components with versioned changes`

---

### Task 5: Exit round trip, secret scan, OpenAPI, docs

**Files:**
- Create: `tests/end_to_end/test_m5_registry_round_trip.py`, `tests/security/test_system_snapshot_secrets.py`
- Modify: `tests/contract/test_openapi_snapshot.py` (add `M5_PATHS`), `docs/api/openapi.json` (regenerate), `README.md` (a registry section of a few lines), `docs/plan/ROADMAP.md` (mark M5), `docs/plan/STATUS.md` (M5 `in review`, test count, open issues: the three open questions if unresolved), this plan (ticks, Deviations)

**Interfaces:**
- Consumes: every endpoint from Tasks 3–4. No new production code is expected. A fix found here goes into the owning module, with its test added there.

- [x] **Step 1: Write the failing tests**

```python
# tests/end_to_end/test_m5_registry_round_trip.py
def test_system_with_llm_retriever_agent_tool_round_trips(api, mint_org):
    # project -> llm connector -> system -> llm(connector) , retriever, agent, tool(parent=agent), data_source(parent=retriever)
    # GET /components returns all five with every field as sent; GET /versions/6 snapshot lists the same five;
    # versions 1..6 each have one matching audit row (ROADMAP M5 exit: all three families, changes auditable)
# tests/security/test_system_snapshot_secrets.py
def test_snapshot_never_contains_connector_config_or_credential(api, mint_org, settings_for_db):
    # connector with credential "sk-PLANTED-m5-…" and base_url "https://planted-m5.example.com/v1"
    # link it, patch, delete; dump every system_config_versions.snapshot, audit_events.details and every
    # API response body -> neither planted string appears
# tests/contract/test_openapi_snapshot.py
M5_PATHS = {"/v1/ai-systems", "/v1/ai-systems/{system_id}", "/v1/ai-systems/{system_id}/components",
            "/v1/ai-systems/{system_id}/components/{component_id}", "/v1/ai-systems/{system_id}/versions",
            "/v1/ai-systems/{system_id}/versions/{version}"}
def test_openapi_contains_every_m5_path(): assert M5_PATHS <= paths
```

- [x] **Step 2: Run** the three files. Expected: the OpenAPI drift test FAILS until regenerated; the others pass if Tasks 3–4 are correct. A failure is a bug in the owning task.
- [x] **Step 3: Regenerate** with `python -m gojeta.cli export-openapi`, and update the docs listed above.
- [x] **Step 4: Gates:** `ruff check . && ruff format --check . && mypy && lint-imports && GOJETA_REQUIRE_DB=1 pytest -q`; `alembic upgrade head && alembic downgrade base && alembic upgrade head` (head `0008`); `pnpm --filter web lint && pnpm --filter web typecheck && pnpm --filter web build`. Expected: all pass. Paste the real output into the PR.
- [x] **Step 5: Commit** `M5.5: registry exit test, secret scan, openapi, docs`

---

## Deviations from ROADMAP (planned; record any new ones here during implementation)
- The ROADMAP cites "baseline 3.0 Phase 3", which is baseline §13 Phase 3. Its "one LLM/RAG/agent path each" is delivered by M7/M10/M11 per G-ADR-015. M5 covers the registry, model metadata, connector associations and config versioning.
- No `DELETE /v1/ai-systems/{id}` (D7). Component delete is a hard delete.
- Added beyond ROADMAP:
  - the parent matrix (D2) and the connector-family fit (D8)
  - `component_type` immutability (D1)
  - the sensitive-key and NUL guardrails on component config (D3)
  - the limits of 50 components, depth 5 and 16 KiB
  - the deferred FK from `ai_systems.current_config_version` to its version row (D4)
  - no-op PATCH writes no version (D5)
  - audit actions `ai_system.retired` and `ai_system.reactivated`
- `execution_location='runner'` and `runner_id` are rejected at the API until M13 (D9).
- `GET /v1/ai-systems/{id}` does not embed components (baseline §8.1 has a separate components list). Component lists follow the house order `created_at DESC, id DESC`.
- Recorded during implementation (PR #31):
  - Task 2's first build (commit d1c6a33 on the old branch) was never pushed; it was rebuilt from this plan on `claude/project-thread-f8krqj`.
  - Sensitive-key matching reads `-` as `_`, so `x-api-key` and `db-password` are rejected too (A14).
  - No-op detection normalises numbers to the form PostgreSQL `jsonb` returns (`-0.0` becomes `0.0`, `1e300` is written out in full), so re-sending an unchanged config does not write a version. `1`, `1.0` and `true` still differ (A4).
  - Lone UTF-16 surrogates are rejected with 422 in every text field and in config, alongside NUL (they cannot be stored and would otherwise surface as a 500).
  - Path IDs with the wrong shape (including NUL) return the same 404 without a query; a malformed `project_id` query parameter returns 422.
  - Only `llm`-family connector types exist today, so `retriever`, `vector_store`, `data_source`, `agent` and `tool` components cannot link a connector until the RAG (M10) and agent (M11) connectors arrive. The family rule is in place and tested.

## Exit checklist (ROADMAP M5)
- [x] A system with `llm`, `retriever`, `agent` and `tool` components (plus `data_source`) round-trips (`test_system_with_llm_retriever_agent_tool_round_trips`)
- [x] Each change bumps the version and writes an audit event (`test_component_crud_bumps_version_and_audits`, `test_patch_bumps_version_and_audits`, `test_concurrent_component_writes_get_consecutive_versions`)
- [x] A connector from another project is rejected with 422 (`test_connector_from_other_project_is_422`, `test_unusable_connector_ids_are_indistinguishable`)
- [x] A cross-tenant system ID gets 404 on every route (`test_cross_tenant_system_is_404`, `test_cross_tenant_component_routes_are_404`)
- [x] No secret in snapshots, audit rows or responses (`test_snapshot_never_contains_connector_config_or_credential`)
- [x] RLS coverage lists the three new tables; versions are append-only (Task 1 tests)
- [x] Alembic up, down and up with head 0008; OpenAPI regenerated and the snapshot test passes
- [ ] All quality gates pass in CI, and the PR lists each criterion with its proof
