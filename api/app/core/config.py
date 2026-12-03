from __future__ import annotations

from functools import lru_cache
from typing import List, Optional

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized environment-driven configuration (Zero Static IPs/Ports Rule)."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Application
    PROJECT_NAME: str = "CTEM Platform"
    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"
    API_V1_STR: str = "/api/v1"

    # Network & Ports (Parameterized via .env)
    UI_PORT: int = 3000
    API_PORT: int = 8000
    API_HOST: str = "0.0.0.0"

    # PostgreSQL 16
    POSTGRES_HOST: str = "postgres"
    POSTGRES_PORT: int = 5432
    POSTGRES_USER: str = "ctem_user"
    POSTGRES_PASSWORD: str = "ctem_secret_password_change_me"
    POSTGRES_DB: str = "ctem_db"
    DATABASE_URL: Optional[str] = None
    SYNC_DATABASE_URL: Optional[str] = None

    # Redis & Celery
    REDIS_HOST: str = "redis"
    REDIS_PORT: int = 6379
    REDIS_URL: Optional[str] = None
    CELERY_BROKER_URL: Optional[str] = None
    CELERY_RESULT_BACKEND: Optional[str] = None

    # Authentication & RBAC
    JWT_SECRET_KEY: str = "change_this_to_a_secure_256_bit_random_secret_key_in_production"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    BOOTSTRAP_ADMIN_EMAIL: str = "admin@ctem.local"
    BOOTSTRAP_ADMIN_PASSWORD: str = "ChangeMeAdmin123!"

    # CORS
    CORS_ORIGINS: str = "*"

    # Scope Guard
    ALLOW_PRIVATE_LAB_SCANS: bool = True
    ALLOW_SIMULATED_FALLBACK: bool = False
    RFC1918_CIDRS: str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
    LOOPBACK_CIDRS: str = "127.0.0.0/8,::1/128"

    # Threat Intelligence
    EPSS_FEED_URL: str = "https://epss.cyentia.com/epss_scores-current.csv.gz"
    KEV_FEED_URL: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    DEFAULT_EPSS_FLOOR: float = 0.02
    INTEL_SYNC_CRON: str = "0 2 * * *"

    # OpenVAS / Greenbone GMP
    OPENVAS_ENABLED: bool = False
    OPENVAS_CONNECTION_TYPE: str = "tls"
    OPENVAS_HOST: str = "gvmd"
    OPENVAS_PORT: int = 9390
    OPENVAS_UNIX_SOCKET: str = "/run/gvmd/gvmd.sock"
    OPENVAS_USERNAME: str = "admin"
    OPENVAS_PASSWORD: str = "admin_openvas_change_me"
    OPENVAS_SCAN_CONFIG_ID: str = "daba56c8-73ec-11df-a475-002264764cea"
    OPENVAS_PORT_LIST_ID: str = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"
    OPENVAS_SCANNER_ID: str = "08b69003-5fc2-4037-a479-93b440211c73"

    # OWASP ZAP
    ZAP_HOST: str = "zap"
    ZAP_PORT: int = 8090
    ZAP_API_KEY: str = "ctem_zap_api_key_change_me"

    # Ticketing (GitHub Issues & Jira)
    TICKET_DEFAULT_PROVIDER: str = "github"
    GITHUB_API_BASE_URL: str = "https://api.github.com"
    GITHUB_TOKEN: str = Field(default="")
    GITHUB_REPO_OWNER: str = Field(default="")
    GITHUB_REPO_NAME: str = Field(default="")

    JIRA_BASE_URL: str = Field(default="")
    JIRA_USER_EMAIL: str = Field(default="")
    JIRA_API_TOKEN: str = Field(default="")
    JIRA_PROJECT_KEY: str = Field(default="CTEM")

    # Storage
    EVIDENCE_UPLOAD_DIR: str = "/app/data/evidence"

    @model_validator(mode="after")
    def assemble_connection_urls(self) -> "Settings":
        if not self.DATABASE_URL:
            self.DATABASE_URL = (
                f"postgresql+asyncpg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
                f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
            )
        if not self.SYNC_DATABASE_URL:
            if self.DATABASE_URL.startswith("postgresql+asyncpg://"):
                self.SYNC_DATABASE_URL = self.DATABASE_URL.replace(
                    "postgresql+asyncpg://", "postgresql+psycopg://", 1
                )
            elif self.DATABASE_URL.startswith("sqlite+aiosqlite://"):
                self.SYNC_DATABASE_URL = self.DATABASE_URL.replace(
                    "sqlite+aiosqlite://", "sqlite://", 1
                )
            else:
                self.SYNC_DATABASE_URL = (
                    f"postgresql+psycopg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
                    f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
                )
        if not self.REDIS_URL:
            self.REDIS_URL = f"redis://{self.REDIS_HOST}:{self.REDIS_PORT}/0"
        if not self.CELERY_BROKER_URL:
            self.CELERY_BROKER_URL = self.REDIS_URL
        if not self.CELERY_RESULT_BACKEND:
            self.CELERY_RESULT_BACKEND = f"redis://{self.REDIS_HOST}:{self.REDIS_PORT}/1"
        return self

    @property
    def cors_origin_list(self) -> List[str]:
        if not self.CORS_ORIGINS or self.CORS_ORIGINS.strip() == "*":
            return ["*"]
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def rfc1918_cidr_list(self) -> List[str]:
        return [cidr.strip() for cidr in self.RFC1918_CIDRS.split(",") if cidr.strip()]

    @property
    def loopback_cidr_list(self) -> List[str]:
        return [cidr.strip() for cidr in self.LOOPBACK_CIDRS.split(",") if cidr.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
