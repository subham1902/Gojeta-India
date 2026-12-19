# Worker isolation: what Compose enforces and what a deployment must add

The job worker runs connector code against customer targets, so it is treated as the least-trusted
process (baseline 3.1, G-ADR-018, G-ADR-024). This page lists the controls and where each is checked.

## Enforced by `compose.yml` and checked in CI (`tests/security/test_compose_isolation.py`)
| Control | How |
|---|---|
| No database route | The worker joins only `queue` (internal) and `egress`. `postgres:5432`, the default gateway on 5432 and 6379, and `host.docker.internal:5432` all fail to connect from inside it. |
| No database credentials | The worker service lists its environment explicitly (no `env_file`); the worker also refuses to start if a database URL is present. |
| Unprivileged | uid 10001, `cap_drop: [ALL]`, `no-new-privileges`, read-only root filesystem, 64 MiB `tmpfs` on `/tmp`, 512 MiB memory, 1 CPU. |
| Redis least privilege | ACL user `worker` (`infrastructure/redis/users.acl.template`): stream commands on `jobs:*` and `results`, `SET`/`INCR`/`EXPIRE` on `nonce:*`, `grant:*` and `limits:*`, read-only `killswitch:*` and `revoked:*`. No `DEL`, `KEYS`, `CONFIG` or `FLUSH*`, also not from Lua. The `default` user is disabled. Each control-plane process has its own user. |
| Metadata IP at the HTTP layer | `SafeHttpClient.for_cloud()` refuses `169.254.169.254` (and every private, loopback and link-local range) before connecting. |
| Host exposure | Published ports (postgres, redis, api) bind to `127.0.0.1`. Postgres, Redis and the API also join the `edge` network only so that Docker can publish their ports; the worker is not on it. |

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
- A compromised worker can post forged results for jobs it has seen, and can delete entries from the streams it consumes (it needs `XDEL` to drop envelopes after use). The ingestor validates every result against the job row (G-ADR-024 item 6).
- The worker's `EVAL` grant allows CPU-heavy Lua; Redis `busy-reply-threshold` and memory limits bound it.
