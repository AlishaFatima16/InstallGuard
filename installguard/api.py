"""REST snapshot plus a WebSocket that pushes new alerts."""

import asyncio
import logging
import os
import random
from contextlib import asynccontextmanager

import psycopg
import redis.asyncio as redis
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from psycopg.rows import dict_row

from .store import CHANNEL

log = logging.getLogger("api")
clients: set[WebSocket] = set()


async def relay():
    delay = 1
    while True:
        try:
            async with redis.from_url(os.environ["REDIS_URL"]).pubsub() as pubsub:
                await pubsub.subscribe(CHANNEL)
                delay = 1
                async for event in pubsub.listen():
                    if event["type"] != "message":
                        continue
                    for client in list(clients):
                        try:
                            await client.send_text(event["data"].decode())
                        except Exception:
                            clients.discard(client)
        except redis.RedisError:
            log.warning("redis unavailable, reconnecting")
            await asyncio.sleep(delay + random.random())
            delay = min(delay * 2, 30)


@asynccontextmanager
async def lifespan(_app):
    task = asyncio.create_task(relay())
    yield
    task.cancel()


app = FastAPI(title="InstallGuard", lifespan=lifespan)


def query(sql, params=()):
    try:
        with psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row, connect_timeout=5) as db:
            return db.execute(sql, params).fetchall()
    except psycopg.OperationalError:
        raise HTTPException(503, "database unavailable") from None


@app.get("/api/snapshot")
def snapshot():
    return {
        "findings": query("SELECT * FROM project_findings ORDER BY project, package"),
        "alerts": query("SELECT * FROM alerts ORDER BY alert_id DESC LIMIT 100"),
        "advisories": query("SELECT advisory_id, group_key, summary FROM advisories"),
        "sources": query("SELECT max(pypi_fetched_at) AS pypi, max(osv_fetched_at) AS osv FROM package_versions")[0],
        "rejects": query("SELECT batch_id, row_no, reason FROM rejects ORDER BY batch_id DESC LIMIT 20"),
    }


@app.post("/api/alerts/{alert_id}/ack")
def acknowledge(alert_id: int):
    rows = query("UPDATE alerts SET acknowledged_at = now() WHERE alert_id=%s RETURNING alert_id", (alert_id,))
    if not rows:
        raise HTTPException(404, "no such alert")
    return rows[0]


@app.websocket("/ws")
async def websocket(socket: WebSocket):
    await socket.accept()
    clients.add(socket)
    try:
        while True:
            await socket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        clients.discard(socket)
