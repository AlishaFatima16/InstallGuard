"""Settings shared by every service, read from environment variables.

Defaults match docker-compose.yml, so the containers need no extra setup.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _float(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    database_url: str
    rabbitmq_url: str
    redis_url: str
    pushgateway_url: str

    pypi_url: str
    osv_url: str

    staging_dir: Path
    inbox_dir: Path

    # Collection schedule (section 3)
    max_lookups_per_api: int
    lookups_per_batch: int
    osv_ttl_hours: float
    pypi_ttl_hours: float
    max_pairs: int

    # HTTP clients and breaker (section 7)
    http_timeout: float
    http_retries: int
    breaker_threshold: int
    retry_base_minutes: float
    retry_max_hours: float

    # Queues (section 4)
    queue_max_length: int
    delivery_limit: int
    republish_limit: int

    # Pause after staging a new inventory so its pairs are looked up in the same run
    inventory_wait: float

    # Worker
    worker_metrics_port: int
    worker_demo_delay: float
    db_retry_max_seconds: float

    events_channel: str


def load_settings() -> Settings:
    return Settings(
        database_url=os.environ.get(
            "DATABASE_URL", "postgresql://installguard:installguard@postgres:5432/installguard"
        ),
        rabbitmq_url=os.environ.get("RABBITMQ_URL", "amqp://installguard:installguard@rabbitmq:5672/%2F"),
        redis_url=os.environ.get("REDIS_URL", "redis://redis:6379/0"),
        pushgateway_url=os.environ.get("PUSHGATEWAY_URL", "pushgateway:9091"),
        pypi_url=os.environ.get("PYPI_URL", "https://pypi.org/pypi").rstrip("/"),
        osv_url=os.environ.get("OSV_URL", "https://api.osv.dev/v1/query"),
        staging_dir=Path(os.environ.get("STAGING_DIR", "/data/staging")),
        inbox_dir=Path(os.environ.get("INBOX_DIR", "/data/inbox")),
        max_lookups_per_api=_int("MAX_LOOKUPS_PER_API", 40),
        lookups_per_batch=_int("LOOKUPS_PER_BATCH", 10),
        osv_ttl_hours=_float("OSV_TTL_HOURS", 6),
        pypi_ttl_hours=_float("PYPI_TTL_HOURS", 24),
        max_pairs=_int("MAX_PAIRS", 100),
        http_timeout=_float("HTTP_TIMEOUT", 10),
        http_retries=_int("HTTP_RETRIES", 2),
        breaker_threshold=_int("BREAKER_THRESHOLD", 3),
        retry_base_minutes=_float("RETRY_BASE_MINUTES", 15),
        retry_max_hours=_float("RETRY_MAX_HOURS", 6),
        queue_max_length=_int("QUEUE_MAX_LENGTH", 500),
        delivery_limit=_int("DELIVERY_LIMIT", 2),
        republish_limit=_int("REPUBLISH_LIMIT", 50),
        inventory_wait=_float("INVENTORY_WAIT", 5),
        worker_metrics_port=_int("WORKER_METRICS_PORT", 9100),
        worker_demo_delay=_float("WORKER_DEMO_DELAY", 0),
        db_retry_max_seconds=_float("DB_RETRY_MAX_SECONDS", 30),
        events_channel=os.environ.get("EVENTS_CHANNEL", "installguard.events"),
    )
