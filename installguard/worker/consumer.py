"""The worker loop (proposal sections 4, 5 and 7).

* prefetch 1: one unacked batch per worker at a time.
* Skip batches already done; ack only after COMMIT.
* Data error (poison): nack and requeue; the 3rd failed delivery is rejected
  to batches.dead and the batch is marked 'failed'. The raw file is kept.
* PostgreSQL down: hold the one message unacked (no attempt used) and retry
  with backoff + jitter (1 -> 30 s), sleeping through pika so heartbeats
  keep the connection alive.
* Redis down: the commit stands; the missed push is counted, not retried.
"""

from __future__ import annotations

import json
import logging
import random
import time

import psycopg

from .. import rabbit
from ..config import Settings
from ..events import alert_event, batch_event
from ..staging import Staging
from . import metrics as m
from . import store
from .transform import BatchDataError, read_batch_file, transform

log = logging.getLogger("installguard.worker")

REQUIRED_KEYS = {"batch_id", "source", "path", "sha256"}


class Worker:
    def __init__(self, cfg: Settings, redis_client=None, rng: random.Random | None = None):
        self.cfg = cfg
        self.staging = Staging(cfg.staging_dir)
        self.rng = rng or random.Random()
        self.db: psycopg.Connection | None = None
        self.amqp = None
        self._redis = redis_client

    # ---------------------------------------------------------------- running
    def run_forever(self) -> None:
        delay = 1.0
        while True:
            try:
                self._consume()
                delay = 1.0
            except Exception as exc:  # noqa: BLE001 - broker restarts, network blips
                log.warning("consumer stopped (%s); reconnecting in %.1fs", exc, delay)
                time.sleep(delay * self.rng.uniform(0.8, 1.2))
                delay = min(delay * 2, 30.0)

    def _consume(self) -> None:
        self.amqp = rabbit.connect(self.cfg.rabbitmq_url)
        channel = self.amqp.channel()
        rabbit.declare_topology(channel, self.cfg.queue_max_length, self.cfg.delivery_limit)
        channel.basic_qos(prefetch_count=1)
        log.info("consuming %s", rabbit.RAW_QUEUE)
        try:
            for method, props, body in channel.consume(rabbit.RAW_QUEUE, inactivity_timeout=5):
                if method is None:
                    self._probe_db()
                    continue
                self.handle(channel, method, props, body)
        finally:
            try:
                self.amqp.close()
            except Exception:  # noqa: BLE001 - already broken
                pass
            self.amqp = None

    # --------------------------------------------------------------- handling
    def handle(self, channel, method, props, body: bytes) -> str:
        """Process one delivery. Returns 'done', 'skipped', 'retry' or 'dead'."""
        m.WORKER_BUSY.set(1)
        started = time.monotonic()
        headers = getattr(props, "headers", None) or {}
        attempts = int(headers.get("x-delivery-count", 0) or 0) + 1
        message: dict = {}
        try:
            message = json.loads(body)
            if not isinstance(message, dict) or not REQUIRED_KEYS <= message.keys():
                raise BatchDataError("message is missing batch_id/source/path/sha256")
            outcome = self.process(message, attempts)
            channel.basic_ack(method.delivery_tag)
            return outcome
        except (BatchDataError, ValueError, psycopg.DataError, psycopg.IntegrityError) as exc:
            return self._poison(channel, method, message, attempts, str(exc))
        finally:
            m.BATCH_SECONDS.observe(time.monotonic() - started)
            m.WORKER_BUSY.set(0)

    def process(self, message: dict, attempts: int) -> str:
        batch_id = message["batch_id"]
        if self._with_db(lambda conn: store.is_done(conn, batch_id)):
            m.BATCHES_SKIPPED.inc()
            log.info("%s already done; skipping", batch_id)
            return "skipped"

        records = read_batch_file(self.staging.resolve(message["path"]), message["sha256"])
        if message["source"] not in ("csv", "pypi", "osv"):
            raise BatchDataError(f"unknown source {message['source']!r}")
        result = transform(message["source"], records)
        if self.cfg.worker_demo_delay > 0:
            self._sleep(self.cfg.worker_demo_delay)  # lets the viva demo kill a worker mid-batch

        outcome = self._with_db(
            lambda conn: store.apply_batch(conn, message, result, attempts, self.cfg.max_pairs)
        )
        if outcome.skipped:
            m.BATCHES_SKIPPED.inc()
            return "skipped"
        m.BATCHES_PROCESSED.labels(message["source"]).inc()
        m.ROWS_WRITTEN.labels(message["source"]).inc(outcome.rows_written)
        for alert in outcome.new_alerts:
            m.ALERTS_CREATED.labels(alert["kind"]).inc()
        log.info(
            "%s done: %d rows, %d new alerts, %d stale, %d rejects",
            batch_id, outcome.rows_written, len(outcome.new_alerts), outcome.stale, outcome.rejects,
        )
        self._push_events(message, outcome)
        return "done"

    def _poison(self, channel, method, message: dict, attempts: int, error: str) -> str:
        final = attempts > self.cfg.delivery_limit
        batch_id = message.get("batch_id") if isinstance(message, dict) else None
        log.warning("batch %s failed (delivery %d): %s", batch_id, attempts, error)
        if batch_id:
            try:
                self._with_db(lambda conn: store.record_failure(conn, message, attempts, error, final))
            except Exception as exc:  # noqa: BLE001
                log.warning("could not record failure for %s: %s", batch_id, exc)
        m.BATCHES_FAILED.labels("true" if final else "false").inc()
        if final:
            channel.basic_nack(method.delivery_tag, requeue=False)  # -> batches.dead
            return "dead"
        channel.basic_nack(method.delivery_tag, requeue=True)
        return "retry"

    # ------------------------------------------------------------- PostgreSQL
    def _connect_db(self) -> psycopg.Connection:
        if self.db is None or self.db.closed:
            self.db = psycopg.connect(self.cfg.database_url, connect_timeout=5)
        return self.db

    def _with_db(self, fn):
        """Run fn(conn), holding the delivery through a PostgreSQL outage."""
        delay = 1.0
        while True:
            try:
                result = fn(self._connect_db())
                m.WORKER_DB_UP.set(1)
                return result
            except (psycopg.OperationalError, psycopg.InterfaceError) as exc:
                m.WORKER_DB_UP.set(0)
                log.warning("PostgreSQL unavailable (%s); retrying in ~%.0fs", str(exc).strip()[:120], delay)
                if self.db is not None:
                    try:
                        self.db.close()
                    except Exception:  # noqa: BLE001
                        pass
                    self.db = None
                self._sleep(delay * self.rng.uniform(0.8, 1.2))
                delay = min(delay * 2, self.cfg.db_retry_max_seconds)

    def _probe_db(self) -> None:
        try:
            conn = self._connect_db()
            conn.execute("SELECT 1")
            conn.commit()
            m.WORKER_DB_UP.set(1)
        except Exception:  # noqa: BLE001
            m.WORKER_DB_UP.set(0)
            self.db = None

    def _sleep(self, seconds: float) -> None:
        # connection.sleep() keeps processing heartbeats while we wait.
        if self.amqp is not None:
            self.amqp.sleep(seconds)
        else:
            time.sleep(seconds)

    # ------------------------------------------------------------------ Redis
    def _redis_client(self):
        if self._redis is None:
            import redis

            self._redis = redis.Redis.from_url(self.cfg.redis_url, socket_timeout=2, socket_connect_timeout=2)
        return self._redis

    def _push_events(self, message: dict, outcome: store.ApplyOutcome) -> None:
        try:
            r = self._redis_client()
            for alert in outcome.new_alerts:
                r.publish(self.cfg.events_channel, alert_event(alert))
            r.publish(
                self.cfg.events_channel,
                batch_event(message["batch_id"], message["source"], len(outcome.new_alerts), outcome.rows_written),
            )
        except Exception as exc:  # noqa: BLE001 - counted, never retried in a loop
            m.EVENTS_FAILED.inc()
            log.warning("redis push failed for %s: %s", message["batch_id"], exc)
