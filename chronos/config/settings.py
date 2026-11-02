"""Explicit environment-to-settings factory; importing this module reads no env."""
from __future__ import annotations

import os
from collections.abc import Mapping

from pydantic import BaseModel, Field


def _bool(value: str, default: bool = False) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"} if value else default


def _csv(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


class Settings(BaseModel):
    PROJECT_NAME: str = "CHRONOS"
    VERSION: str = "2.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    API_HOST: str = "127.0.0.1"
    API_PORT: int = 8000
    API_BASE_URL: str = "http://127.0.0.1:8000"
    COLLECTOR_MODE: str = "psutil"
    COLLECTOR_ENABLED: bool = True
    KAFKA_BOOTSTRAP_SERVERS: str = "localhost:9092"
    KAFKA_TOPIC: str = "raw.events"
    KAFKA_GROUP_ID: str = "aiva-api-pipeline"
    KAFKA_MAX_POLL_RECORDS: int = 100
    KAFKA_MAX_EVENT_BYTES: int = 262144
    KAFKA_DLQ_TOPIC: str = "raw.events.dlq"
    KAFKA_METRICS_TOPIC: str = "collector.metrics"
    KAFKA_SECURITY_PROTOCOL: str = "PLAINTEXT"
    KAFKA_SASL_MECHANISM: str = ""
    KAFKA_SASL_USERNAME: str = ""
    KAFKA_SASL_PASSWORD: str = ""
    KAFKA_SSL_CA_FILE: str = ""
    KAFKA_SSL_CERT_FILE: str = ""
    KAFKA_SSL_KEY_FILE: str = ""
    KAFKA_EVENT_HMAC_SECRET: str = ""
    KAFKA_EVENT_HMAC_OLD_SECRET: str = ""
    KAFKA_EVENT_MAX_AGE_SECONDS: int = 300
    ENABLE_EXPERIMENTAL_INTENT_PREDICTION: bool = False
    DEFAULT_RISK_DECAY: float = 0.7
    MAX_RISK_ITERATIONS: int = 3
    MIN_HIGH_RISK_THRESHOLD: float = 0.5
    DEFAULT_WORKSTATION_MULTIPLIER: float = 1.0
    REQUIRE_APPROVAL_FOR_DESTRUCTIVE: bool = True
    RESPONSE_DRY_RUN: bool = True
    RESPONSE_MAX_ACTIONS_PER_MINUTE: int = 5
    RESPONSE_PROTECTED_PIDS: str = ""
    QUARANTINE_DIR: str = "/tmp/chronos_quarantine"
    CORS_ORIGINS: list[str] = Field(default_factory=lambda: [
        "http://localhost:3000", "http://127.0.0.1:3000",
        "http://localhost:5173", "http://127.0.0.1:5173",
    ])
    TRUSTED_PROXY_CIDRS: list[str] = Field(default_factory=list)
    SCAN_MAX_FILE_BYTES: int = 10 * 1024 * 1024
    SCAN_TIMEOUT_SECONDS: float = 3.0
    SCAN_MAX_FILES: int = 200
    GRAPH_NODE_TTL_SECONDS: int = 86400
    GRAPH_MAX_NODES: int = 10000
    EVENT_MAX_IN_MEMORY: int = 10000
    DATABASE_URL: str = ""
    MIGRATION_DATABASE_URL: str = ""
    EXECUTOR_SOCKET_PATH: str = "/run/aiva-executor/executor.sock"
    API_IDENTITY_FILE: str = "/run/aiva-executor/api.identity.json"
    EXECUTOR_API_UID: int = -1

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if environ is None else environ
        return cls(
            ENVIRONMENT=env.get("CHRONOS_ENV", "development"),
            DEBUG=_bool(env.get("CHRONOS_DEBUG", "true"), True),
            API_HOST=env.get("CHRONOS_API_HOST", "127.0.0.1"),
            API_PORT=int(env.get("CHRONOS_API_PORT", "8000")),
            API_BASE_URL=env.get("AIVA_API_URL", "http://127.0.0.1:8000"),
            COLLECTOR_MODE=env.get("COLLECTOR_MODE", "psutil").strip().lower(),
            COLLECTOR_ENABLED=_bool(env.get("AIVA_COLLECTOR_ENABLED", "true"), True),
            KAFKA_BOOTSTRAP_SERVERS=env.get("AIVA_KAFKA_BROKERS", "localhost:9092"),
            KAFKA_TOPIC=env.get("AIVA_KAFKA_TOPIC", "raw.events"),
            KAFKA_GROUP_ID=env.get("AIVA_KAFKA_GROUP_ID", "aiva-api-pipeline"),
            KAFKA_MAX_POLL_RECORDS=int(env.get("AIVA_KAFKA_MAX_POLL_RECORDS", "100")),
            KAFKA_MAX_EVENT_BYTES=int(env.get("AIVA_KAFKA_MAX_EVENT_BYTES", str(262144))),
            KAFKA_DLQ_TOPIC=env.get("AIVA_KAFKA_DLQ_TOPIC", "raw.events.dlq"),
            KAFKA_METRICS_TOPIC=env.get("AIVA_KAFKA_METRICS_TOPIC", "collector.metrics"),
            KAFKA_SECURITY_PROTOCOL=env.get("AIVA_KAFKA_SECURITY_PROTOCOL", "PLAINTEXT").upper(),
            KAFKA_SASL_MECHANISM=env.get("AIVA_KAFKA_SASL_MECHANISM", ""),
            KAFKA_SASL_USERNAME=env.get("AIVA_KAFKA_SASL_USERNAME", ""),
            KAFKA_SASL_PASSWORD=env.get("AIVA_KAFKA_SASL_PASSWORD", ""),
            KAFKA_SSL_CA_FILE=env.get("AIVA_KAFKA_SSL_CA_FILE", ""),
            KAFKA_SSL_CERT_FILE=env.get("AIVA_KAFKA_SSL_CERT_FILE", ""),
            KAFKA_SSL_KEY_FILE=env.get("AIVA_KAFKA_SSL_KEY_FILE", ""),
            KAFKA_EVENT_HMAC_SECRET=env.get("AIVA_KAFKA_EVENT_HMAC_SECRET", ""),
            KAFKA_EVENT_HMAC_OLD_SECRET=env.get("AIVA_KAFKA_EVENT_HMAC_OLD_SECRET", ""),
            KAFKA_EVENT_MAX_AGE_SECONDS=int(env.get("AIVA_KAFKA_EVENT_MAX_AGE_SECONDS", "300")),
            ENABLE_EXPERIMENTAL_INTENT_PREDICTION=_bool(env.get("AIVA_ENABLE_EXPERIMENTAL_INTENT_PREDICTION", "false")),
            RESPONSE_DRY_RUN=_bool(env.get("AIVA_RESPONSE_DRY_RUN", "true"), True),
            RESPONSE_MAX_ACTIONS_PER_MINUTE=int(env.get("AIVA_RESPONSE_MAX_ACTIONS_PER_MINUTE", "5")),
            RESPONSE_PROTECTED_PIDS=env.get("AIVA_RESPONSE_PROTECTED_PIDS", ""),
            QUARANTINE_DIR=env.get("CHRONOS_QUARANTINE_DIR", "/tmp/chronos_quarantine"),
            CORS_ORIGINS=_csv(env.get("AIVA_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173")),
            TRUSTED_PROXY_CIDRS=_csv(env.get("AIVA_TRUSTED_PROXY_CIDRS", "")),
            SCAN_MAX_FILE_BYTES=int(env.get("AIVA_SCAN_MAX_FILE_BYTES", str(10 * 1024 * 1024))),
            SCAN_TIMEOUT_SECONDS=float(env.get("AIVA_SCAN_TIMEOUT_SECONDS", "3")),
            SCAN_MAX_FILES=int(env.get("AIVA_SCAN_MAX_FILES", "200")),
            GRAPH_NODE_TTL_SECONDS=int(env.get("AIVA_GRAPH_NODE_TTL_SECONDS", "86400")),
            GRAPH_MAX_NODES=int(env.get("AIVA_GRAPH_MAX_NODES", "10000")),
            EVENT_MAX_IN_MEMORY=int(env.get("AIVA_EVENT_MAX_IN_MEMORY", "10000")),
            DATABASE_URL=env.get("AIVA_DATABASE_URL", ""),
            MIGRATION_DATABASE_URL=env.get("AIVA_MIGRATION_DATABASE_URL", ""),
            EXECUTOR_SOCKET_PATH=env.get("AIVA_EXECUTOR_SOCKET", "/run/aiva-executor/executor.sock"),
            API_IDENTITY_FILE=env.get("AIVA_API_IDENTITY_FILE", "/run/aiva-executor/api.identity.json"),
            EXECUTOR_API_UID=int(env.get("AIVA_EXECUTOR_API_UID", "-1")),
        )


def get_settings(environ: Mapping[str, str] | None = None) -> Settings:
    """Create a fresh validated configuration for the application or tests."""
    return Settings.from_env(environ)
