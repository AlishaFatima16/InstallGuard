"""Worker metrics exposed on :9100/metrics (proposal section 8)."""

from prometheus_client import Counter, Gauge, Histogram

BATCHES_PROCESSED = Counter("batches_processed", "Batches committed to PostgreSQL", ["source"])
BATCHES_SKIPPED = Counter("batches_skipped", "Deliveries skipped because the batch was already done")
BATCHES_FAILED = Counter("batches_failed", "Batches that failed processing", ["final"])
BATCH_SECONDS = Histogram(
    "batch_processing_seconds",
    "Time from delivery to ack",
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60),
)
ROWS_WRITTEN = Counter("rows_written", "Rows inserted or updated", ["source"])
ALERTS_CREATED = Counter("alerts_created", "New alerts", ["kind"])
EVENTS_FAILED = Counter("events_publish_failed", "Redis pushes that failed (not retried)")
WORKER_BUSY = Gauge("worker_busy", "1 while a batch is being processed")
WORKER_DB_UP = Gauge("worker_db_up", "1 if the last PostgreSQL contact succeeded")
