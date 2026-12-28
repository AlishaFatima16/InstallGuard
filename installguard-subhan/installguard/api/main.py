"""InstallGuard API (proposal section 4, steps 6-7, and section 8).

REST:  GET  /api/snapshot   everything the dashboard needs, with filters
       GET  /api/alerts     alert history
       POST /api/alerts/{id}/ack
       GET  /api/batches, /api/rejects, /api/health
WS:    /ws                  pushes events from Redis channel installguard.events

On every (re)connect the browser reloads the REST snapshot, which recovers
anything Redis pub/sub missed while a link was down.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, generate_latest

from ..config import load_settings
from ..events import dumps
from ..timeutil import to_iso, utcnow
from . import queries as q

log = logging.getLogger("installguard.api")
cfg = load_settings()

WS_CLIENTS = Gauge("api_websocket_clients", "Open WebSocket connections")
WS_SENT = Counter("api_websocket_messages_sent", "Messages pushed to browsers")
REDIS_UP = Gauge("api_redis_up", "1 while subscribed to the events channel")


class Hub:
    def __init__(self):
        self.clients: set[WebSocket] = set()
        self.redis_up = False

    async def add(self, ws: WebSocket) -> None:
        self.clients.add(ws)
        WS_CLIENTS.set(len(self.clients))

    def remove(self, ws: WebSocket) -> None:
        self.clients.discard(ws)
        WS_CLIENTS.set(len(self.clients))

    async def broadcast(self, text: str) -> None:
        for ws in list(self.clients):
            try:
                await ws.send_text(text)
                WS_SENT.inc()
            except Exception:  # noqa: BLE001 - browser went away
                self.remove(ws)

    async def listen_redis(self) -> None:
        """Subscribe to Redis; on failure reconnect with jittered backoff."""
        import redis.asyncio as aioredis

        delay = 1.0
        was_down = False
        while True:
            client = aioredis.from_url(cfg.redis_url)
            try:
                pubsub = client.pubsub()
                await pubsub.subscribe(cfg.events_channel)
                self.redis_up = True
                REDIS_UP.set(1)
                delay = 1.0
                if was_down:
                    # Events may have been missed: tell browsers to reload the snapshot.
                    await self.broadcast(dumps({"type": "resync", "reason": "events link restored"}))
                await self.broadcast(dumps({"type": "status", "redis": "up"}))
                async for msg in pubsub.listen():
                    if msg.get("type") == "message":
                        data = msg["data"]
                        await self.broadcast(data.decode() if isinstance(data, bytes) else data)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                log.warning("redis subscription lost: %s", exc)
            finally:
                try:
                    await client.aclose()
                except Exception:  # noqa: BLE001
                    pass
            if self.redis_up:
                await self.broadcast(dumps({"type": "status", "redis": "down"}))
            self.redis_up = False
            REDIS_UP.set(0)
            was_down = True
            await asyncio.sleep(delay * random.uniform(0.8, 1.2))
            delay = min(delay * 2, 30.0)


hub = Hub()


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(hub.listen_redis())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="InstallGuard API", version="1.0.0", lifespan=lifespan)


def _db() -> psycopg.Connection:
    try:
        return psycopg.connect(cfg.database_url, connect_timeout=3)
    except psycopg.OperationalError as exc:
        raise HTTPException(status_code=503, detail=f"database unavailable: {exc}") from None


def _json(payload) -> Response:
    return Response(content=dumps(payload), media_type="application/json")


@app.get("/api/health")
def health():
    db_ok = True
    try:
        with psycopg.connect(cfg.database_url, connect_timeout=3) as conn:
            conn.execute("SELECT 1")
    except Exception:  # noqa: BLE001
        db_ok = False
    status = 200 if db_ok else 503
    return JSONResponse({"db": db_ok, "redis": hub.redis_up, "ws_clients": len(hub.clients)}, status_code=status)


@app.get("/api/snapshot")
def snapshot(
    project: str | None = None,
    package: str | None = None,
    status: str | None = Query(default=None, pattern="^(" + "|".join(q.STATUSES) + ")$"),
    history: bool = False,
):
    with _db() as conn:
        payload = {
            "generated_at": to_iso(utcnow()),
            "summary": q.summary(conn),
            "findings": q.findings(conn, project, package, status),
            "alerts": q.alerts(conn, include_acknowledged=history, limit=100 if history else 50, project=project),
            "filters": q.filter_options(conn),
            "ingest": q.ingest_status(cfg.staging_dir),
            "live": {"redis": hub.redis_up},
        }
    return _json(payload)


@app.get("/api/alerts")
def list_alerts(include_acknowledged: bool = False, limit: int = Query(default=50, ge=1, le=500)):
    with _db() as conn:
        return _json(q.alerts(conn, include_acknowledged, limit))


@app.post("/api/alerts/{alert_id}/ack")
def ack_alert(alert_id: int):
    with _db() as conn:
        row = q.acknowledge(conn, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="alert not found")
    return _json(row)


@app.get("/api/batches")
def list_batches(limit: int = Query(default=50, ge=1, le=500)):
    with _db() as conn:
        return _json(q.batches(conn, limit))


@app.get("/api/rejects")
def list_rejects(batch_id: str | None = None):
    with _db() as conn:
        return _json(q.rejects(conn, batch_id))


@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.websocket("/ws")
async def websocket(ws: WebSocket):
    await ws.accept()
    await hub.add(ws)
    try:
        await ws.send_text(json.dumps({"type": "hello", "redis": "up" if hub.redis_up else "down"}))
        while True:
            await ws.receive_text()  # keep-alive pings from the browser; nothing else expected
    except WebSocketDisconnect:
        pass
    finally:
        hub.remove(ws)
