"""RabbitMQ setup shared by the ingestor, the workers and the replay tool."""

import json
import os

import pika

QUEUE, DEAD = "batches.raw", "batches.dead"


def connect():
    connection = pika.BlockingConnection(pika.URLParameters(os.environ["RABBITMQ_URL"]))
    channel = connection.channel()
    channel.queue_declare(DEAD, durable=True, arguments={"x-queue-type": "quorum"})
    channel.queue_declare(QUEUE, durable=True, arguments={
        "x-queue-type": "quorum", "x-max-length": 500, "x-overflow": "reject-publish",
        "x-delivery-limit": 2, "x-dead-letter-exchange": "", "x-dead-letter-routing-key": DEAD})
    channel.confirm_delivery()  # publish fails loudly if the queue is full
    return connection, channel


def publish(channel, message):
    channel.basic_publish("", QUEUE, json.dumps(message), mandatory=True,
                          properties=pika.BasicProperties(delivery_mode=2))
