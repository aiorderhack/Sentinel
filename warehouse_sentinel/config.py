"""Central configuration loaded from environment variables."""

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    # Anthropic — set exactly one of these
    anthropic_api_key: str | None = None
    anthropic_auth_token: str | None = None
    claude_model: str = "claude-sonnet-4-6"

    # Application
    app_name: str = "warehouse-sentinel"
    log_level: str = "INFO"
    environment: str = "development"

    # API server
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_secret_key: str

    # Redis (event bus + cache)
    redis_url: str = "redis://localhost:6379/0"

    # Audit DB (PostgreSQL)
    audit_db_url: str = "postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel_audit"

    # Kafka (optional streaming ingestion)
    kafka_brokers: str = "localhost:9092"
    kafka_topic_events: str = "warehouse.events"
    kafka_topic_alerts: str = "warehouse.alerts"

    # Warehouse connectors — set one or more
    snowflake_account: str | None = None
    snowflake_user: str | None = None
    snowflake_password: str | None = None
    snowflake_warehouse: str | None = None
    snowflake_database: str | None = None

    bigquery_project: str | None = None
    bigquery_credentials_json: str | None = None  # path to SA key file

    redshift_dsn: str | None = None

    # Scan settings
    scan_interval_seconds: int = Field(default=60, ge=10)
    max_rows_per_scan: int = Field(default=10_000, ge=100)
    pii_confidence_threshold: float = Field(default=0.85, ge=0.0, le=1.0)

    # Alert settings
    alert_webhook_url: str | None = None
    slack_bot_token: str | None = None
    slack_alert_channel: str = "#security-alerts"


settings = Settings()  # type: ignore[call-arg]
