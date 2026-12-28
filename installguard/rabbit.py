"""RabbitMQ topology and publishing (proposal section 4, step 3).

batches.raw  quorum queue, max 500 messages, reject-publish when full,
             delivery limit 2 -> the 3rd failed delivery is dead-lettered
batches.dead quorum queue holding poison batches
"""

from __future__ import annotations

import json
import logging

import pika
from pika.exceptions import NackError, UnroutableError

RAW_QUEUE = "batches.raw"
DEAD_QUEUE = "batches.dead"

log = logging.getLogger(__name__)


def raw_queue_arguments(max_length: int, delivery_limit: int) -> dict:
    return {
        "x-queue-type": "quorum",
        "x-max-length": max_length,
        "x-overflow": "reject-publish",
        "x-delivery-limit": delivery_limit,
        "x-dead-letter-exchange": "",
        "x-dead-letter-routing-key": DEAD_QUEUE,
    }


def declare_topology(channel, max_length: int, delivery_limit: int) -> None:
    """Idempotent: ingestor, workers and tools all declare the same queues."""
    channel.queue_declare(DEAD_QUEUE, durable=True, arguments={"x-queue-type": "quorum"})
    channel.queue_declare(RAW_QUEUE, durable=True, arguments=raw_queue_arguments(max_length, delivery_limit))


def connect(url: str, heartbeat: int = 60) -> pika.BlockingConnection:
    params = pika.URLParameters(url)
    params.heartbeat = heartbeat
    params.blocked_connection_timeout = 30
    params.connection_attempts = 1
    params.socket_timeout = 10
    return pika.BlockingConnection(params)


class Publisher:
    """Persistent messages with publisher confirms.

    publish() returns True only when the broker confirmed the message. A full
    queue (reject-publish) or an unroutable message returns False, so the
    caller keeps the pending marker and retries on the next run.
    """

    def __init__(self, url: str, max_length: int, delivery_limit: int):
        self.connection = connect(url)
        self.channel = self.connection.channel()
        self.channel.confirm_delivery()
        declare_topology(self.channel, max_length, delivery_limit)

    def publish(self, message: dict) -> bool:
        try:
            self.channel.basic_publish(
                exchange="",
                routing_key=RAW_QUEUE,
                body=json.dumps(message).encode("utf-8"),
                properties=pika.BasicProperties(
                    delivery_mode=pika.DeliveryMode.Persistent,
                    content_type="application/json",
                    message_id=message["batch_id"],
                ),
                mandatory=True,
            )
            return True
        except (NackError, UnroutableError) as exc:
            log.warning("broker refused %s: %s", message["batch_id"], exc)
            return False

    def close(self) -> None:
        try:
            self.connection.close()
        except Exception:  # noqa: BLE001 - closing a broken connection
            pass
