# Gojeta

API-first, connector-based, provider-neutral AI assurance platform (LLM + RAG + agents). Architecture baseline: `docs/adr/` (G-ADR-001..014, frozen v1.0). Current phase: **0 – Foundation**. Nothing beyond health checks is implemented yet.

## Local setup
```bash
cp .env.example .env        # edit the password
docker compose up -d        # postgres + redis
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head        # migrations from an empty DB
uvicorn gojeta_api.main:app --reload   # http://localhost:8000/v1/health/ready
pnpm install && pnpm --filter web dev  # http://localhost:3000
```
## Checks
`ruff check . && mypy && pytest` (API); `pnpm --filter web lint typecheck build` (web).
