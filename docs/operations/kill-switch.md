# Kill switches, revocation markers and Redis persistence

The worker enforces three Redis markers before it opens a job's credential, and again every 0.5 s while a connector call runs (`gojeta.execution.worker`). The database-side checks in the dispatcher and the result ingestor still apply; the markers make a stop take effect within a second instead of at the next dispatch or ingest.

Since M6 an operator key (Gojeta organisation, scope `admin:killswitch`) can engage or release the global switch and a per-assessment stop with `POST /v1/admin/killswitch {"scope": "global"|"assessment", "assessment_id"?, "engaged": bool}`; each call is audited. Cancelling an assessment sets `killswitch:assessment:{id}` (7 h TTL) before the cancel commits. The `redis-cli` procedure below still works as a fallback. Connector markers are normally set by the API (suspend and revoke), and revocation markers by revoking an authorisation. Use `redis-cli` for those only to inspect them or to recover from a failed commit.

## The markers

| Key | Set by | Value | TTL | Effect on jobs |
|---|---|---|---|---|
| `killswitch:global` | operator (`admin` only) | any value (use `on`) | none | Every job is refused before it starts (`failed`, `error_code=killswitch`). A running connector call is cancelled within 0.5 s (`cancelled`, `killswitch`). |
| `killswitch:connector:{connector_id}` | API `POST /v1/connectors/{id}/suspend` (`suspended`) and `/revoke` (`revoked`) | `suspended` or `revoked` | none | That connector's jobs are refused or cancelled: `revoked` gives `error_code=connector_revoked`, any other value gives `killswitch`. |
| `revoked:ath:{authorisation_id}` | API `POST /v1/authorisations/{id}/revoke` | `1` | 7 h (longer than any job) | Jobs issued under that authorisation are refused or cancelled (`authorisation_revoked`). |

Precedence when several are set: `revoked:ath:*`, then the connector marker, then the global switch.

What the control plane does with those results:
- **Health jobs.** A health result refused or cancelled by a marker is not a health signal. The connector's failure count, status and `last_health` stay as they are, and nothing is audited. The ingestor counts each one as `health_skipped:<code>` in `service_events_total{service="ingestor"}`. The scheduler does not read Redis, so it keeps issuing health jobs every 15 minutes while the global switch is set. Each one is refused and skipped, so no connector is degraded because an operator stopped the fleet.
- **Validate jobs.** A refused validation moves the connector from `validating` to `failed`, with the code as `status_reason`. Once the switch is lifted, the user validates it again.
- Revoked connectors and authorisations are also blocked in the database (the dispatcher issues nothing for them and the ingestor discards their results), so the markers are a second, faster layer.

## Connecting as `admin`

Only `admin` can write `killswitch:global`. The `api` user can `SET` markers and `DEL` connector markers but cannot delete the global switch or any revocation marker, and the `worker` user can only read them (`infrastructure/redis/users.acl.template`). Run `redis-cli` inside the Redis container so the password comes from the container's environment and never appears on a command line or in shell history:

```bash
docker compose exec redis sh -c 'REDISCLI_AUTH="$REDIS_ADMIN_PASSWORD" redis-cli --user admin'
```

The examples below are typed at that prompt. Services use database 0, which is the default.

## Global kill switch

Stop every job:
```
SET killswitch:global on
```
Check it:
```
EXISTS killswitch:global        # 1 = set
```
Lift it:
```
DEL killswitch:global
```
Jobs that were refused while the switch was set are not retried. Health checks resume at the next scheduler tick. Connectors whose validation was refused are `failed` and need a new `POST /v1/connectors/{id}/validate`.

## Connector markers

Use the API for normal operation: `POST /v1/connectors/{id}/suspend` sets `suspended` and `POST /v1/connectors/{id}/revoke` sets `revoked`. Validating a suspended connector again clears its `suspended` marker through a compare-and-delete script, which never deletes a `revoked` marker.

Inspect:
```
GET killswitch:connector:con_...
SCAN 0 MATCH killswitch:connector:* COUNT 1000
```

Set one by hand, for example to stop one connector's jobs at once while you investigate:
```
SET killswitch:connector:con_... suspended
```
A hand-set marker does not change the connector's status in the database. Either suspend the connector through the API as well, or delete the marker when you are done.

**Stale marker after a failed commit.** The API writes the marker before it commits the status change, so a failed commit leaves a stricter state: the marker is set, but the database still says `active` or `degraded`. This fails safe: the worker refuses the connector's jobs, and its health checks are skipped rather than counted. To recover:
1. Read the connector: `GET /v1/connectors/{id}`.
2. If the status is `suspended` or `revoked`, the marker is correct. Leave it.
3. If the status is `active` or `degraded`, either repeat the intended API call (suspend or revoke) so that the database matches the marker, or, if the change is no longer wanted, delete the marker:
   ```
   DEL killswitch:connector:con_...
   ```
Never delete a `revoked` marker for a connector whose database status is `revoked`.

## Revocation markers

Inspect:
```
GET revoked:ath:ath_...
TTL revoked:ath:ath_...
SCAN 0 MATCH revoked:ath:* COUNT 1000
```
A marker expires after 7 hours. By then no job issued before the revocation can still be alive, and the database blocks every new one. The API can never delete a revocation marker.

**Stale marker after a failed commit.** If `GET /v1/authorisations/{id}` still shows `active` while the marker exists, revoke it again through the API. If the revocation is no longer wanted, delete the marker as `admin`: `DEL revoked:ath:ath_...`.

## Persistence

Redis runs with AOF persistence in Compose (`infrastructure/redis/entrypoint.sh`): `appendonly yes`, `appendfsync everysec`, no RDB snapshots, data on the named volume `redisdata` mounted at `/data`. A restart keeps every marker, counter and nonce. At most about one second of writes can be lost in a crash. `tests/security/test_compose_isolation.py::test_redis_persists_safety_state_with_aof` checks the configuration and the volume. `docker compose down -v` deletes the volume, and everything below with it.

Production durability and high availability (replication, backups, managed Redis) are decided in M9. Until then, if Redis data is lost:

| Lost state | Consequence | What still protects you | Operator action |
|---|---|---|---|
| `killswitch:global` | the global stop is silently lifted | nothing on the worker side | set it again at once |
| `killswitch:connector:*` | suspended or revoked connectors' in-flight jobs are no longer stopped by the worker | the dispatcher issues no job for a suspended or revoked connector; the ingestor discards results for revoked ones | none needed for new jobs; re-suspend if in doubt |
| `revoked:ath:*` | already-issued jobs under a revoked authorisation can run to the end | the dispatcher refuses new jobs; the ingestor discards their results | none needed for new jobs |
| `limits:ath:*` (cumulative request and token budgets, per-minute counters) | an authorisation's `max_requests_total` and `max_tokens_total` start again from zero, so the total across its lifetime can be exceeded | the per-job caps (3 requests per health job, 10 per validation) | review usage; revoke and re-issue the authorisation if its budget matters |
| `nonce:*`, `grant:*` | a signed job captured from Redis before the loss could be replayed until it expires (at most 15 minutes after issue) | signature, expiry and tenant checks; the ingestor applies a job's result only once | none |
| queued jobs and unacked results | jobs are never run; results are never applied | the expiry sweep ends each job as `expired_no_result` (a validating connector becomes `failed`; a health job counts as one failure) | validate again where needed |

## Other operating notes

- **Health checks spend the authorisation's budget.** Every health request is charged to the authorisation's cumulative `max_requests_total` (G-ADR-018), like any other request. At the default 15-minute interval that is 96 checks a day per connector, each with 1 or 2 requests. When the budget is exhausted, health jobs report `limit_exceeded`. That result is not counted as a health failure, so the connector keeps its status, but no more health data arrives, and validation fails with `limit_exceeded`. Issue a new authorisation with a larger budget.
- **The authorisation's own per-minute rate** refuses requests with `authorisation_rate_limited`. This is not a target failure either, and is skipped for health, as above.
- **A transient failure to post a result turns a success into `worker_lost`.** If the worker finishes a job but cannot write the result to Redis, the job entry stays pending. After the 5-minute idle time it is redelivered. Redelivery is terminal (G-ADR-024), so the worker posts `failed/worker_lost` and a validating connector becomes `failed`. Validate again. If the result write also keeps failing, the expiry sweep ends the job as `expired_no_result`.
- **Dropped results.** The ingestor drops a result it cannot apply after 3 deliveries (`results_dropped_total{reason="dropped_poison"}`). The expiry sweep then ends the job. An outage longer than the job's lifetime plus 60 seconds also ends jobs as `expired_no_result`.
