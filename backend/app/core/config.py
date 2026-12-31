import os
from typing import List

from pydantic import Field, validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="AIVA_",
        case_sensitive=False,
        static_root_path=None,
    )

    # Security
    jwt_secret: str = Field(..., description="JWT signing secret — must be set in production")
    algorithm: str = Field(default="HS256", description="JWT algorithm")
    access_token_expire_hours: int = Field(default=8, description="Access token lifetime")

    # Database
    database_url: str = Field(
        ..., description="PostgreSQL/TimescaleDBAsync connection URL"
    )

    # Kafka
    kafka_bootstrap_servers: str = Field(
        default="kafka:9092", description="Kafka bootstrap server addresses"
    )
    kafka_group_id: str = Field(
        default="aiva-ks-consumer", description="Consumer group ID"
    )

    # Service
    host: str = Field(default="0.0.0.0", description="Bind host")
    port: int = Field(default=8000, description="Bind port")
    cors_origins: str = Field(
        default="http://localhost:3000,http://127.0.0.1:3000",
        description="Comma-separated CORS origins",
    )

    # Feature flags
    enable_intent_prediction: bool = Field(default=True, description="Enable ML intent prediction")
    enable_feature_extraction: bool = Field(default=True, description="Enable syscall feature extraction")
    enable_ebpf_monitoring: bool = Field(default=False, description="Enable eBPF telemetry monitoring")

    # Telemetry
    service_name: str = Field(default="aiva-ks", description="Service name for observability")
    environment: str = Field(default="development", description="Deployment environment")

    @validator("jwt_secret", pre=True)
    def jwt_secret_must_be_set(cls, v):
        if not v or v.strip() in {"test-secret", "your-jwt-secret-change-this", ""}:
            raise ValueError(
                "JWT secret must be configured via AIVA_JWT_SECRET environment variable"
            )
        return v

    @validator("cors_origins", pre=True)
    def parse_cors_origins(cls, v):
        if isinstance(v, list):
            return ",".join(v)
        return v


settings = Settings()