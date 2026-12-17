from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Process settings, read from the environment (and a local .env in development)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", populate_by_name=True)

    # Runtime URL: connects as the non-owner, RLS-bound role `gojeta_app`.
    database_url: str = Field(validation_alias="DATABASE_URL")
    # Migration URL: connects as `gojeta_owner`, which owns schema public.
    migration_database_url: str = Field(validation_alias="MIGRATION_DATABASE_URL")
    # Superuser URL, used only by `gojeta.cli db-bootstrap` and test fixtures.
    database_admin_url: str | None = Field(default=None, validation_alias="DATABASE_ADMIN_URL")
    redis_url: str = Field(default="redis://localhost:6379/0", validation_alias="REDIS_URL")
    api_key_pepper: SecretStr = Field(validation_alias="GOJETA_API_KEY_PEPPER")
    env: Literal["dev", "test", "live"] = Field(default="dev", validation_alias="GOJETA_ENV")


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]  # required fields come from the environment
