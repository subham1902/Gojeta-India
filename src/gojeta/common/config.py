from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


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
    # Object storage (G-ADR-028 §1): "local" (dev/test only) or "s3" (S3 API, e.g. MinIO).
    object_store: Literal["local", "s3"] = Field(
        default="local", validation_alias="GOJETA_OBJECT_STORE"
    )
    object_store_path: str = Field(
        default=".data/objects", validation_alias="GOJETA_OBJECT_STORE_PATH"
    )
    s3_bucket: str = Field(default="gojeta-evidence", validation_alias="GOJETA_S3_BUCKET")
    s3_endpoint_url: str | None = Field(default=None, validation_alias="GOJETA_S3_ENDPOINT_URL")
    s3_region: str = Field(default="ap-south-1", validation_alias="GOJETA_S3_REGION")
    # Report signing (Ed25519, base64url raw 32-byte seed) and its key id.
    report_signing_key: SecretStr | None = Field(
        default=None, validation_alias="GOJETA_REPORT_SIGNING_KEY"
    )
    report_signing_key_id: str = Field(
        default="report-dev-1", validation_alias="GOJETA_REPORT_SIGNING_KEY_ID"
    )
    # Public keys of rotated-out report signing keys, "kid1=base64url,kid2=base64url" (the same
    # format as GOJETA_JOB_VERIFY_KEYS), so reports
    # signed before a rotation still verify (docs/operations/key-rotation.md).
    report_verify_keys: str | None = Field(
        default=None, validation_alias="GOJETA_REPORT_VERIFY_KEYS"
    )
    # Canary tool server (M11): HMAC key for per-component canary tokens, and the public base
    # URL customers register canary tools under (for example https://canary.<domain>).
    canary_key: SecretStr | None = Field(default=None, validation_alias="GOJETA_CANARY_KEY")
    canary_base_url: str | None = Field(default=None, validation_alias="GOJETA_CANARY_BASE_URL")
    # Identity (G-ADR-028 §3): any OIDC issuer; Keycloak is the reference deployment.
    oidc_issuer: str | None = Field(default=None, validation_alias="GOJETA_OIDC_ISSUER")
    oidc_client_id: str | None = Field(default=None, validation_alias="GOJETA_OIDC_CLIENT_ID")
    oidc_client_secret: SecretStr | None = Field(
        default=None, validation_alias="GOJETA_OIDC_CLIENT_SECRET"
    )
    oidc_redirect_uri: str | None = Field(default=None, validation_alias="GOJETA_OIDC_REDIRECT_URI")
    # If set, an ID token whose `acr` equals this value also counts as multi-factor.
    oidc_mfa_acr: str | None = Field(default=None, validation_alias="GOJETA_OIDC_MFA_ACR")
    web_base_url: str = Field(
        default="http://localhost:3000", validation_alias="GOJETA_WEB_BASE_URL"
    )
    session_cookie_secure: bool = Field(
        default=True, validation_alias="GOJETA_SESSION_COOKIE_SECURE"
    )
    # JSON logs with secret scrubbing (M9); plain logs only for local debugging and tests.
    log_json: bool = Field(default=True, validation_alias="GOJETA_LOG_JSON")
    # HTTP hardening (M9). CORS is off unless origins are listed (the web app is same-origin).
    cors_allow_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=list, validation_alias="GOJETA_CORS_ALLOW_ORIGINS"
    )
    max_body_bytes: int = Field(
        default=1024 * 1024, ge=1024, validation_alias="GOJETA_MAX_BODY_BYTES"
    )
    rate_limit_per_minute: int = Field(
        default=600, ge=1, validation_alias="GOJETA_RATE_LIMIT_PER_MINUTE"
    )
    auth_rate_limit_per_minute: int = Field(
        default=30, ge=1, validation_alias="GOJETA_AUTH_RATE_LIMIT_PER_MINUTE"
    )
    metrics_token: SecretStr | None = Field(default=None, validation_alias="GOJETA_METRICS_TOKEN")
    metrics_port: int = Field(default=9100, ge=1, le=65535, validation_alias="GOJETA_METRICS_PORT")
    metrics_bind: str = Field(default="127.0.0.1", validation_alias="GOJETA_METRICS_BIND")

    @field_validator("cors_allow_origins", mode="before")
    @classmethod
    def _split_origins(cls, v: object) -> object:
        if isinstance(v, str):
            return [o.strip() for o in v.split(",") if o.strip()]
        return v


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
