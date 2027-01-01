# Metrics and dashboards (local stack)

M4 Task 9, G-ADR-025. Prometheus and Grafana run only under the Compose profile `observability`.

## Start
1. In `.env`, set `GOJETA_METRICS_TOKEN` (for example `python -c "import secrets; print(secrets.token_urlsafe(32))"`) and `GRAFANA_ADMIN_PASSWORD`. Grafana refuses to start without the password.
2. `docker compose --profile observability up -d`
3. Open Grafana at `http://127.0.0.1:${GRAFANA_PORT:-3000}` (user `admin`). The dashboard **Gojeta overview** is provisioned from `infrastructure/observability/grafana/dashboards/gojeta-overview.json`; edit that file, not the UI (UI edits are disabled).

## What is exposed where
| Process | Endpoint | Protection |
|---|---|---|
| api | `GET /metrics` on the API port | `Authorization: Bearer <GOJETA_METRICS_TOKEN>` (constant-time compare); 404 when the token is unset; not in OpenAPI |
| worker, ingestor, scheduler | `:9100/metrics` | bound only to the service's alias on the internal `queue` network (`<service>-queue`); unreachable from `egress`, `edge` or loopback |
| prometheus | not published | internal networks `queue` and `observability` only; reads the API token from a Compose secret |
| grafana | `127.0.0.1:${GRAFANA_PORT:-3000}` | admin password from `.env`; sign-up and anonymous access off |

## Metrics
- `http_requests_total{route,method,status_class}`, `http_request_duration_seconds{route,method}`: `route` is the matched route template or `unmatched`, never the raw path.
- `jobs_processed_total{job_type,outcome}` (`completed|failed|cancelled|rejected`; rejected means dead-lettered, including a job dead-lettered after too many deliveries, which is counted even if posting its result fails; an unverified job has `job_type="unknown"`), `job_duration_seconds{job_type}`.
- `queue_depth{stream}`: read from Redis by the API at scrape time (job streams, `jobs:dead`, `results`) with `XLEN` only and a 2 s socket timeout. If Redis is slow, down or refuses the read, the samples are left out and a warning (error class only) is logged; the rest of the scrape succeeds.
- `results_dropped_total{reason}` and `service_events_total{service,event}`: the ingestor's and scheduler's event counters. `reason="invalid_result"` includes results entries the queue could not parse at all or that were deleted before they were read (each also logged at warning with the entry id only).

Label values come only from fixed sets. No ID, URL, tenant name or credential ever becomes a label (`tests/integration/test_metrics.py`).
