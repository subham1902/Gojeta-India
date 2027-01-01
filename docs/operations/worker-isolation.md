# Worker isolation: what Compose enforces and what a deployment must add

The job worker runs connector code against customer targets, so it is treated as the least-trusted
process (baseline 3.1, G-ADR-018, G-ADR-024). This page lists the controls and where each is checked.

## Enforced by `compose.yml` and checked in CI (`tests/security/test_compose_isolation.py`)
| Control | How |
|---|---|
| No database route | The worker joins only `queue` (internal) and `egress`. `postgres:5432`, the default gateway on 5432 and 6379, and `host.docker.internal:5432` all fail to connect from inside it. |
| No database credentials | The worker service lists its environment explicitly (no `env_file`); the worker also refuses to start if a database URL is present. |
| Unprivileged | uid 10001, `cap_drop: [ALL]`, `no-new-privileges`, read-only root filesystem, 64 MiB `tmpfs` on `/tmp`, 512 MiB memory, 1 CPU. |
| Redis least privilege | One ACL user per process (`infrastructure/redis/users.acl.template`, Redis 7.2+; Compose pins `redis:7.4`). Redis 7 selectors bind each write command to its own key patterns, so no write command reaches a stream key; a command called from Lua is checked the same way. The `default` user is disabled. Grants are listed below; the job cycle (enqueue, claim, ack, dead-letter, post and ack a result, rate-limit pipeline) and the denials are run as each user in CI. |
| Metadata IP at the HTTP layer | `SafeHttpClient.for_cloud()` refuses `169.254.169.254` (and every private, loopback and link-local range) before connecting. |
| Host exposure | Published ports (postgres, redis, api) bind to `127.0.0.1`. Postgres, Redis and the API also join the `edge` network only so that Docker can publish their ports; the worker is not on it. |

### Redis grants (exactly as in the ACL file)
Every service user also has `+ping +client|setinfo +client|setname` and no channels. "Root" means the user's own key patterns; `( … )` is a selector.

| User | Root keys and commands | Selectors |
|---|---|---|
| `worker` | `~jobs:* ~results`: `XGROUP CREATE`, `XAUTOCLAIM`, `XREADGROUP`, `XACK`, `XDEL`, `XPENDING`, `XLEN`; `MULTI`/`EXEC`/`DISCARD` | `(~results ~jobs:dead XADD)`, `(~jobs:* XCLAIM)` (hands back extra entries of a multi-stream read), `(~nonce:* ~grant:* SET GET)`, `(~limits:* GET INCR INCRBY DECR EXPIRE EVAL)`, `(%R~killswitch:* %R~revoked:* GET MGET)` (read-only) |
| `ingestor` | `~results`: `XGROUP CREATE`, `XAUTOCLAIM`, `XREADGROUP`, `XACK`, `XDEL`, `XPENDING`, `XLEN`; `MULTI`/`EXEC`/`DISCARD` | `(~jobs:* XGROUP CREATE)`: on job streams only the group creation of `_ensure_groups` |
| `api` | `~jobs:* ~results`: `XGROUP CREATE`, `XLEN` | `(~jobs:connector.validate ~jobs:compose-probe XADD)`, `(~killswitch:* ~revoked:* SET)`, `(~killswitch:connector:* GET DEL EVAL)` for the dispatcher's clear-suspend script |
| `scheduler` | `~jobs:* ~results`: `XGROUP CREATE`, `XLEN` | `(~jobs:connector.health ~jobs:compose-probe XADD)`; no kill-switch or revocation access |
| `admin` | `~* &* +@all` | host tooling and tests only, never a service |

Consequences, each asserted by `tests/security/test_compose_isolation.py`:
- No service can `SET`, `EXPIRE`, `INCR`, `DEL` or `XTRIM` a stream key (`jobs:*`, `results`), directly or from Lua.
- `XADD` is granted only on the streams each service writes in code: api on `jobs:connector.validate` (the only job type it issues), scheduler on `jobs:connector.health`, worker on `results` and `jobs:dead`. So `XADD … MAXLEN 0`/`MINID` cannot empty `results` or `jobs:dead` from the api or scheduler, nor a job stream from the worker. `jobs:compose-probe` is the isolation self-test stream; no code reads it. M6 adds `jobs:test.execute` to the api grant when the api starts issuing that job type.
- The ingestor cannot read, ack, delete or inspect job-stream entries; it can only create its groups there.
- The worker has no `DEL` at all and cannot write `killswitch:*` or `revoked:*`; it can `SET`/`INCR` only `nonce:*`, `grant:*` and `limits:*`.
- The api can delete only `killswitch:connector:*` keys and can never delete a revocation marker. Code deletes one only through the compare-and-delete script (a `suspended` marker), but the grant itself is not value-conditional: ACLs cannot confine `DEL` to a script, so a compromised api could also clear a connector marker whose value is `revoked`. The api already has database access, so this adds little.
- The api and scheduler send no pipelines, so they have no `MULTI`/`EXEC`.

## Deployment requirements (not asserted in CI)
- **Block the metadata IP at the network layer.** Connector code reaches the network only through `SafeHttpClient`, but a raw socket from a compromised dependency would not. On Docker hosts add a `DOCKER-USER` rule for the worker's egress network, for example:
  ```bash
  iptables -I DOCKER-USER -s <egress-subnet> -d 169.254.169.254/32 -j DROP
  iptables -I DOCKER-USER -s <egress-subnet> -d <rfc1918 and host ranges> -j DROP
  ```
  On Kubernetes use a NetworkPolicy with equivalent egress denies. Cloud providers' IMDSv2 hop limits are a useful second layer.
- **Host services must not listen on all interfaces.** The gateway checks fail only because nothing on the host listens on the bridge address. A host Redis or Postgres bound to `0.0.0.0` is reachable from the worker (the isolation test catches this locally).
- **Secrets.** Real deployments inject `GOJETA_WORKER_JOB_PRIVATE_KEY` and the Redis passwords from a secret manager, not a `.env` file.

## Known residual risks
- **Peers on `queue`.** The worker shares the internal `queue` network with Redis, the api (port 8000), the ingestor and scheduler metrics listeners (9100) and, with the `observability` profile, Prometheus (9090, whose query API has no authentication). Metrics carry no tenant data, so the exposure is low. A separate `metrics` network would not help: Prometheus pulls, so it must share a network with every scrape target, the worker included, and the worker could still reach port 9090 there. Restricting it needs Prometheus web authentication or push-based collection; decide with the M9 hosting work.
- **Kill switches live in Redis.** Operator procedures, what each marker does, and what is lost if Redis data is lost: [kill-switch.md](kill-switch.md). Compose runs Redis with AOF persistence on the `redisdata` volume; production durability is M9.
- A compromised worker can post forged results for jobs it has seen, and can delete entries from `jobs:*` and `results` (it needs `XDEL` to drop envelopes after use; ACL key patterns cannot tell its own stream from `results`). The ingestor validates every result against the job row (G-ADR-024 item 6).
- `XADD` accepts `MAXLEN`/`MINID`, and Redis ACLs cannot restrict command arguments (only commands, first-argument subcommands and keys). A user can therefore still empty the streams it legitimately writes: the worker `results` and `jobs:dead`, the api `jobs:connector.validate`, the scheduler `jobs:connector.health`. Key scoping removes every other trim path (asserted in CI). The code never sends a trim option.
- The worker's `EVAL` grant allows CPU-heavy Lua; Redis `busy-reply-threshold` and memory limits bound it.
