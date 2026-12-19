# syntax=docker/dockerfile:1
# One image for api, worker, ingestor and scheduler. Each Compose service sets its own command.
FROM python:3.13-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml ./
COPY src ./src
# Optional build secret `ca`: a CA bundle for builds behind a TLS-inspecting proxy.
RUN --mount=type=secret,id=ca,required=false \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    python -m venv /opt/venv && /opt/venv/bin/pip install .

FROM python:3.13-slim
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN groupadd --system --gid 10001 gojeta \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin gojeta
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY alembic.ini ./
COPY infrastructure/migrations ./infrastructure/migrations
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "gojeta.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
