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
| `worker` | `~jobs:* ~results`: `XGROUP CREATE`, `XADD`, `XAUTOCLAIM`, `XREADGROUP`, `XACK`, `XDEL`, `XPENDING`, `XLEN`; `MULTI`/`EXEC`/`DISCARD` | `(~nonce:* ~grant:* SET GET)`, `(~limits:* GET INCR INCRBY DECR EXPIRE EVAL)`, `(%R~killswitch:* %R~revoked:* GET MGET)` (read-only) |
| `ingestor` | `~jobs:* ~results`: `XGROUP CREATE`, `XAUTOCLAIM`, `XREADGROUP`, `XACK`, `XDEL`, `XPENDING`, `XLEN`; `MULTI`/`EXEC`/`DISCARD` | none |
| `api` | `~jobs:* ~results`: `XADD`, `XGROUP CREATE`, `XLEN` | `(~killswitch:* ~revoked:* SET)`, `(~killswitch:connector:* GET DEL EVAL)` for the dispatcher's clear-suspend script |
| `scheduler` | `~jobs:* ~results`: `XADD`, `XGROUP CREATE`, `XLEN` | none: no kill-switch or revocation access |
| `admin` | `~* &* +@all` | host tooling and tests only, never a service |

Consequences, each asserted by `tests/security/test_compose_isolation.py`:
- No service can `SET`, `EXPIRE`, `INCR`, `DEL` or `XTRIM` a stream key (`jobs:*`, `results`), directly or from Lua.
- The worker has no `DEL` at all and cannot write `killswitch:*` or `revoked:*`; it can `SET`/`INCR` only `nonce:*`, `grant:*` and `limits:*`.
- The api can delete only `killswitch:connector:*` keys (the compare-and-delete script clears a `suspended` marker) and can never delete a revocation marker.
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
- A compromised worker can post forged results for jobs it has seen, and can delete entries from `jobs:*` and `results` (it needs `XDEL` to drop envelopes after use; ACL key patterns cannot tell its own stream from `results`). The ingestor validates every result against the job row (G-ADR-024 item 6).
- `XADD` accepts `MAXLEN`/`MINID`, so any user with `XADD` on a stream can trim it (the worker on `jobs:dead` and `results`, the api and scheduler on `jobs:*`). ACLs cannot forbid a command option; the code never sends one.
- The worker's `EVAL` grant allows CPU-heavy Lua; Redis `busy-reply-threshold` and memory limits bound it.
