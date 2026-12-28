"""Push one run's metrics to the Pushgateway (the ingestor exits after each run)."""

from __future__ import annotations

import logging
import time

from prometheus_client import CollectorRegistry, Gauge, push_to_gateway

from .run import RunReport

log = logging.getLogger("installguard.ingestor")


def push_run_metrics(gateway: str, report: RunReport, duration: float, last_success: float | None) -> None:
    reg = CollectorRegistry()
    now = time.time()
    Gauge("installguard_ingest_last_run_timestamp_seconds", "End of the last ingestor run", registry=reg).set(now)
    if last_success is not None:
        Gauge(
            "installguard_ingest_last_success_timestamp_seconds",
            "End of the last completed ingestor run",
            registry=reg,
        ).set(last_success)
    Gauge("installguard_ingest_run_duration_seconds", "Duration of the last run", registry=reg).set(duration)
    Gauge("installguard_ingest_batches_staged", "Batches staged in the last run", registry=reg).set(
        report.batches_staged
    )
    Gauge("installguard_ingest_batches_published", "Batches confirmed by RabbitMQ in the last run", registry=reg).set(
        report.batches_published
    )
    Gauge("installguard_ingest_pending_markers", "Staged batches still waiting to be published", registry=reg).set(
        report.pending_after
    )
    Gauge("installguard_ingest_inbox_files_staged", "CSV files staged in the last run", registry=reg).set(
        report.inbox_staged
    )
    Gauge("installguard_ingest_watchlist_pairs", "Package-version pairs on the watchlist", registry=reg).set(
        report.watchlist_pairs
    )
    Gauge("installguard_ingest_watchlist_from_cache", "1 if PostgreSQL was down and the cache was used", registry=reg).set(
        1 if report.watchlist_from_cache else 0
    )
    lookups = Gauge("installguard_ingest_lookups", "Lookups in the last run", ["source", "outcome"], registry=reg)
    deferred = Gauge(
        "installguard_ingest_lookups_deferred", "Due lookups left for a later run", ["source", "reason"], registry=reg
    )
    breaker = Gauge("installguard_ingest_breaker_open", "1 if the source's breaker opened", ["source"], registry=reg)
    for source, s in report.sources.items():
        lookups.labels(source, "ok").set(s.fetched_ok)
        lookups.labels(source, "failed").set(s.failed)
        deferred.labels(source, "breaker").set(s.deferred_breaker)
        deferred.labels(source, "budget").set(s.over_budget)
        breaker.labels(source).set(1 if s.breaker_open else 0)
    try:
        push_to_gateway(gateway, job="installguard_ingestor", registry=reg, timeout=5)
    except Exception as exc:  # noqa: BLE001 - metrics must never fail a run
        log.warning("pushgateway unavailable: %s", exc)
