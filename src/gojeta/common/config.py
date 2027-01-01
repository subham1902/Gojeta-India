from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Process settings, read from the environment (and a local .env in development)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", populate_by_name=True)

    # Runtime URL: connects as the non-owner, RLS-bound role `gojeta_app`.
    database_url: str = Field(validation_alias="DATABASE_URL")
    # Migration URL: connects as `gojeta_owner`, which owns schema public. Only migrations and
    # owner-side CLI commands need it, so long-running services are started without it.
    migration_database_url: str | None = Field(
        default=None, validation_alias="MIGRATION_DATABASE_URL"
    )
    # Superuser URL, used only by `gojeta.cli db-bootstrap` and test fixtures.
    database_admin_url: str | None = Field(default=None, validation_alias="DATABASE_ADMIN_URL")
    redis_url: str = Field(default="redis://localhost:6379/0", validation_alias="REDIS_URL")
    api_key_pepper: SecretStr = Field(validation_alias="GOJETA_API_KEY_PEPPER")
    # Local secret store keyring (base64url, 32 bytes each). See G-ADR-023 and `rotate-kek`.
    secret_kek: SecretStr | None = Field(default=None, validation_alias="GOJETA_SECRET_KEK")
    secret_kek_version: int = Field(default=1, ge=1, validation_alias="GOJETA_SECRET_KEK_VERSION")
    secret_kek_old: SecretStr | None = Field(default=None, validation_alias="GOJETA_SECRET_KEK_OLD")
    secret_kek_old_version: int | None = Field(
        default=None, ge=1, validation_alias="GOJETA_SECRET_KEK_OLD_VERSION"
    )
    env: Literal["dev", "test", "live"] = Field(default="dev", validation_alias="GOJETA_ENV")
    # Job protocol keys (G-ADR-024); generate with `python -m gojeta.cli gen-job-keys`.
    # Signing key: control plane only. Verify keys ("kid=public,..."): workers. Worker key pair:
    # the public half seals credential grants, the private half stays on the worker.
    job_signing_key: SecretStr | None = Field(
        default=None, validation_alias="GOJETA_JOB_SIGNING_KEY"
    )
    job_signing_key_id: str | None = Field(
        default=None, validation_alias="GOJETA_JOB_SIGNING_KEY_ID"
    )
    job_verify_keys: SecretStr | None = Field(
        default=None, validation_alias="GOJETA_JOB_VERIFY_KEYS"
    )
    worker_job_public_key: SecretStr | None = Field(
        default=None, validation_alias="GOJETA_WORKER_JOB_PUBLIC_KEY"
    )
    worker_job_private_key: SecretStr | None = Field(
        default=None, validation_alias="GOJETA_WORKER_JOB_PRIVATE_KEY"
    )
    metrics_token: SecretStr | None = Field(default=None, validation_alias="GOJETA_METRICS_TOKEN")
    metrics_port: int = Field(default=9100, ge=1, le=65535, validation_alias="GOJETA_METRICS_PORT")
    metrics_bind: str = Field(default="127.0.0.1", validation_alias="GOJETA_METRICS_BIND")


class WorkerSettings(BaseSettings):
    """Worker process settings: environment only (no .env), and no database fields at all.

    The worker never calls `get_settings()`; it refuses to start when a database URL is present.
    """

    model_config = SettingsConfigDict(env_file=None, extra="ignore", populate_by_name=True)

    redis_url: str = Field(default="redis://localhost:6379/0", validation_alias="REDIS_URL")
    job_verify_keys: SecretStr = Field(validation_alias="GOJETA_JOB_VERIFY_KEYS")
    worker_job_private_key: SecretStr = Field(validation_alias="GOJETA_WORKER_JOB_PRIVATE_KEY")
    metrics_port: int = Field(default=9100, ge=1, le=65535, validation_alias="GOJETA_METRICS_PORT")
    metrics_bind: str = Field(
        default="127.0.0.1",
        validation_alias="GOJETA_METRICS_BIND",
        description="Address or host name (resolved once) for the metrics server; in Compose, "
        "the worker's alias on the internal queue network.",
    )
    env: Literal["dev", "test", "live"] = Field(default="dev", validation_alias="GOJETA_ENV")


def require_migration_url(settings: Settings) -> str:
    """The owner URL, or a clear error for processes started without it."""
    if not settings.migration_database_url:
        raise RuntimeError("MIGRATION_DATABASE_URL is not set")
    return settings.migration_database_url


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]  # required fields come from the environment
