"""Consume batches: verify, transform, write in one transaction, then acknowledge."""

import hashlib
import json
import logging
import os
import random
import time
from pathlib import Path

import pika
import psycopg
import redis
from prometheus_client import Counter, Gauge, Histogram, start_http_server

from . import broker, store, transform

log = logging.getLogger("worker")
PROCESSED = Counter("batches_processed_total", "Batches completed", ["source"])
FAILED = Counter("batches_failed_total", "Batch attempts that failed", ["source"])
ROWS = Counter("rows_written_total", "Rows written")
SECONDS = Histogram("batch_processing_seconds", "Time per batch")
BUSY = Gauge("worker_busy", "1 while processing a batch")
DB_UP = Gauge("worker_db_up", "1 if PostgreSQL answers")


def read_batch(message):
    path = Path(message["path"])
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != message["sha256"]:
        raise transform.BadBatch("checksum mismatch: raw file is corrupt")
    lines = [json.loads(line) for line in data.decode("utf-8").splitlines()]
    if message["source"] == "csv":
        rows, rejects = transform.inventory(lines[0]["body"][0])
        return rows, rejects, lines[0]["fetched_at"]
    return [transform.lookup(message["source"], line) for line in lines]


class Worker:
    def __init__(self):
        self.db = None
        self.events = redis.Redis.from_url(os.environ["REDIS_URL"], socket_timeout=3)

    def database(self):
        if self.db is None or self.db.closed:
            self.db = psycopg.connect(os.environ["DATABASE_URL"], autocommit=True, connect_timeout=5)
        return self.db

    def check_database(self):
        try:
            self.database().execute("SELECT 1")
            DB_UP.set(1)
        except psycopg.Error:
            DB_UP.set(0)
            self.db = None

    def process(self, message):
        db = self.database()
        if not store.start_batch(db, message):
            return
        lines = read_batch(message)
        rows, alerts = store.write_batch(db, message, message["source"], lines)
        ROWS.inc(rows)
        PROCESSED.labels(message["source"]).inc()
        log.info("%s done: %d rows, %d new alerts", message["batch_id"], rows, len(alerts))
        for project, package, version, kind, key in alerts:  # only after COMMIT
            try:
                self.events.publish(store.CHANNEL, json.dumps(
                    {"project": project, "package": package, "version": version, "kind": kind, "group_key": key}))
            except redis.RedisError:
                log.warning("live push missed; the dashboard reloads it from the database")

    def handle(self, connection, channel, method, properties, body):
        delay = 1
        BUSY.set(1)
        try:
            message = json.loads(body)
            while True:
                try:
                    with SECONDS.time():
                        self.process(message)
                    DB_UP.set(1)
                    break
                except psycopg.OperationalError as error:
                    # outage, not bad data: keep the message and do not use up an attempt
                    DB_UP.set(0)
                    self.db = None
                    log.warning("database unavailable (%s), retrying in about %ds", type(error).__name__, delay)
                    connection.sleep(delay + random.random())
                    delay = min(delay * 2, 30)
            channel.basic_ack(method.delivery_tag)
        except Exception as error:  # poison batch: RabbitMQ dead-letters it after the 3rd failure
            attempts = int((properties.headers or {}).get("x-delivery-count", 0))
            log.error("batch failed (delivery %d): %s", attempts + 1, error)
            source = "unknown"
            try:
                message = json.loads(body)
                source = message["source"]
                if attempts >= 2:
                    store.fail_batch(self.database(), message, str(error))
            except Exception:
                log.exception("could not record the failure")
            FAILED.labels(source).inc()
            channel.basic_nack(method.delivery_tag, requeue=True)
        finally:
            BUSY.set(0)

    def run(self):
        connection, channel = broker.connect()
        channel.basic_qos(prefetch_count=1)
        for method, properties, body in channel.consume(broker.QUEUE, inactivity_timeout=5):
            if method is None:
                self.check_database()
                continue
            self.handle(connection, channel, method, properties, body)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    logging.getLogger("pika").setLevel(logging.WARNING)
    start_http_server(8000)
    worker, delay = Worker(), 1
    worker.check_database()
    while True:
        try:
            worker.run()
        except pika.exceptions.AMQPError as error:
            log.warning("RabbitMQ connection lost (%s), reconnecting", type(error).__name__)
            time.sleep(delay + random.random())
            delay = min(delay * 2, 30)


if __name__ == "__main__":
    main()
