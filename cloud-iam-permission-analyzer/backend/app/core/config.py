"""Application settings loaded from environment variables."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "Cloud IAM Permission Analyzer"
    app_env: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    log_level: str = "INFO"
    allowed_origins: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173"

    # Database: PostgreSQL in production; explicit SQLite allowed for local/test runs
    database_url: str = "sqlite:///./cloud_iam_analyzer.db"

    # Security keys: ephemeral CSPRNG fallback only outside production
    jwt_secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    jwt_refresh_secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    field_encryption_key: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    service_signing_secret: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    password_reset_expire_minutes: int = 30
    email_verify_expire_hours: int = 24
    max_failed_login_attempts: int = 5
    account_lockout_minutes: int = 15
    rate_limit_per_minute: int = 120
    auth_rate_limit_per_minute: int = 25

    # AWS Integration
    aws_default_region: str = "us-east-1"
    aws_secrets_manager_enabled: bool = False
    aws_secrets_manager_prefix: str = "cloud-iam-analyzer/"
    aws_sts_session_duration_seconds: int = 900
    aws_scanner_role_name: str = "CloudIAMAnalyzerReadOnlyRole"
    aws_provisioner_role_arn: str = ""
    aws_identity_center_instance_arn: str = ""
    aws_identity_center_identity_store_id: str = ""

    # SMTP
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from_email: str = "noreply@cloud-iam-analyzer.example.com"
    smtp_use_tls: bool = True

    # Reports
    reports_dir: str = "./reports_output"
    report_s3_bucket: str = ""

    # OWASP Agentic AI Security Controls
    ai_agent_max_actions_per_hour: int = 60
    ai_agent_kill_switch_enabled: bool = False
    ai_max_policy_bytes: int = 262144
    ai_max_json_depth: int = 12

    @field_validator("jwt_secret_key", "jwt_refresh_secret_key", "service_signing_secret")
    @classmethod
    def validate_secret_length(cls, value: str) -> str:
        if len(value) < 32:
            raise ValueError("Security secrets must be at least 32 characters long.")
        return value

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"

    def enforce_production_safety(self) -> None:
        if not self.is_production:
            return
        if self.debug:
            raise RuntimeError("DEBUG must be false in production.")
        if self.database_url.startswith("sqlite"):
            raise RuntimeError("SQLite is not permitted in production; configure PostgreSQL.")
        for key_name in ("jwt_secret_key", "jwt_refresh_secret_key", "field_encryption_key", "service_signing_secret"):
            val = getattr(self, key_name)
            if "CHANGE_ME" in val or len(val) < 32:
                raise RuntimeError(f"{key_name.upper()} must be set to a strong random value in production.")
        if "*" in self.cors_origins:
            raise RuntimeError("Wildcard CORS origins are forbidden in production.")


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.enforce_production_safety()
    return settings
