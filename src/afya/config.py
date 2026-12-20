"""Settings, read from the environment (12-factor). Secrets never have defaults."""

from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AFYA_", env_file=".env", extra="ignore")

    env: str = "development"
    database_url: str = "sqlite+pysqlite:///./afya-dev.db"

    # Field encryption. Comma-separated "keyid:base64(32 bytes)"; the first key encrypts,
    # all keys decrypt, so keys can be rotated without rewriting old rows at once.
    data_keys: str = Field(min_length=10)
    # Separate key for blind indexes (keyed hashes used for exact-match search).
    index_key: str = Field(min_length=32)

    # OpenID Connect (Keycloak realm).
    oidc_issuer: str = "http://localhost:8080/realms/afya"
    oidc_audience: str = "afya-api"
    # Where the API fetches signing keys. Defaults to the issuer's JWKS endpoint; set it
    # separately when the API reaches the identity provider by an internal address.
    oidc_jwks_url: str | None = None

    # Attachments: any S3-compatible store (AWS S3, SeaweedFS, MinIO, Ceph).
    s3_endpoint: str | None = None
    s3_bucket: str = "afya-attachments"
    s3_region: str = "af-south-1"
    s3_create_bucket: bool = False
    max_attachment_bytes: int = 25 * 1024 * 1024

    public_base_url: str = "http://localhost:8000"

    @model_validator(mode="after")
    def _production_rules(self) -> "Settings":
        if self.env == "production":
            if self.database_url.startswith("sqlite"):
                raise ValueError("production needs PostgreSQL (AFYA_DATABASE_URL)")
            if not self.oidc_issuer.startswith("https://"):
                raise ValueError("production needs an https OIDC issuer")
        return self

    @property
    def jwks_url(self) -> str:
        return self.oidc_jwks_url or f"{self.oidc_issuer}/protocol/openid-connect/certs"


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
