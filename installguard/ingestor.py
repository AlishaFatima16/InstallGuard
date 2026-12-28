"""One ingestion run (started by cron): fetch what is due, stage it raw, publish, exit."""

import fcntl
import hashlib
import json
import logging
import os
import random
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import requests
from prometheus_client import CollectorRegistry, Gauge, push_to_gateway

from . import broker, transform

log = logging.getLogger("ingestor")
FRESH = {"osv": 6 * 3600, "pypi": 24 * 3600}
BUDGET, BATCH, BREAKER_AT, REPUBLISH = 40, 10, 3, 50


def now():
    return datetime.now(timezone.utc).isoformat()


def load(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def save(path, text):
    """Atomic write: a crash leaves the old file or the new one, never half of one."""
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


def retry_delay(failures):
    """15 minutes, doubling to 6 hours, with 10 percent jitter."""
    return min(900 * 2 ** (failures - 1), 6 * 3600) * random.uniform(0.9, 1.1)


def request(session, method, url, sleep=time.sleep, **kwargs):
    """At most 2 retries with backoff and jitter. 200 and 404 are answers."""
    for attempt in range(3):
        try:
            response = session.request(method, url, timeout=10, **kwargs)
            if response.status_code in (200, 404):
                return response
            error, wait = f"HTTP {response.status_code}", response.headers.get("Retry-After")
        except requests.RequestException as exception:
            error, wait = type(exception).__name__, None
        if attempt < 2:
            seconds = float(wait) if str(wait).isdigit() else 2 ** attempt
            sleep(min(seconds, 30) + random.random())
    raise RuntimeError(error)


def fetch(session, source, package, version, sleep=time.sleep):
    """Status and raw bodies exactly as received (OSV results may span pages)."""
    if source == "pypi":
        url = f"{os.environ.get('PYPI_URL', 'https://pypi.org')}/pypi/{package}/{version}/json"
        response = request(session, "GET", url, sleep)
        return response.status_code, [response.text]
    url = f"{os.environ.get('OSV_URL', 'https://api.osv.dev')}/v1/query"
    query = {"package": {"name": package, "ecosystem": "PyPI"}, "version": version}
    bodies = []
    for _ in range(20):
        response = request(session, "POST", url, sleep, json=query)
        if response.status_code != 200:
            raise RuntimeError(f"HTTP {response.status_code}")
        bodies.append(response.text)
        token = response.json().get("next_page_token")
        if not token:
            return 200, bodies
        query["page_token"] = token
    raise RuntimeError("too many result pages")


def lookups(session, source, pairs, state, clock=time.time, sleep=time.sleep):
    """Fetch due pairs within the budget. Returns (lines, deferred, breaker_open)."""
    due = [p for p in pairs if state.get(f"{source}|{p[0]}|{p[1]}", {}).get("next", 0) <= clock()]
    due.sort(key=lambda p: state.get(f"{source}|{p[0]}|{p[1]}", {}).get("next", 0))
    lines, row, done = [], 0, 0
    for package, version in due[:BUDGET]:
        key = f"{source}|{package}|{version}"
        line = {"package": package, "version": version, "fetched_at": now()}
        try:
            line["status"], line["body"] = fetch(session, source, package, version, sleep)
            state[key] = {"next": clock() + FRESH[source], "failures": 0}
            row = 0
        except (RuntimeError, ValueError) as error:
            failures = state.get(key, {}).get("failures", 0) + 1
            state[key] = {"next": clock() + retry_delay(failures), "failures": failures}
            line["error"] = str(error)
            row += 1
        lines.append(line)
        done += 1
        if row >= BREAKER_AT:
            log.warning("%s breaker open after %d failures in a row", source, row)
            break
    return lines, len(due) - done, row >= BREAKER_AT


def stage(root, source, lines):
    """Write raw JSON Lines plus a pending marker that survives until RabbitMQ confirms."""
    batch_id = f"{source}-{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-{uuid.uuid4().hex[:6]}"
    text = "".join(json.dumps(line) + "\n" for line in lines)
    path = root / "raw" / f"{batch_id}.jsonl"
    save(path, text)
    message = {"batch_id": batch_id, "source": source, "path": str(path),
               "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    save(root / "pending" / f"{batch_id}.json", json.dumps(message))


def republish(root):
    markers = sorted((root / "pending").glob("*.json"), key=lambda p: p.stat().st_mtime)
    if not markers:
        return 0
    connection, channel = broker.connect()
    sent = 0
    try:
        for marker in markers[:REPUBLISH]:
            broker.publish(channel, load(marker, {}))
            marker.unlink()
            sent += 1
    finally:
        connection.close()
    return sent


def try_republish(root):
    try:
        return republish(root)
    except Exception as error:  # broker down or full: files and markers stay for next run
        log.warning("publish failed, will retry next run: %s", type(error).__name__)
        return 0


def scan_inbox(root, inbox, seen):
    for file in sorted(inbox.glob("*.csv")):
        try:
            text = file.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as error:
            log.warning("cannot read %s: %s", file.name, type(error).__name__)
            continue
        digest = hashlib.sha256(text.encode()).hexdigest()
        if seen.get(file.name) != digest:
            stage(root, "csv", [{"file": file.name, "fetched_at": now(), "body": [text]}])
            seen[file.name] = digest


def watchlist(root):
    """Pairs to look up, from PostgreSQL, or the cached copy if it is down."""
    cache = root / "state" / "watchlist.json"
    try:
        import psycopg

        with psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=5) as db:
            pairs = db.execute("SELECT DISTINCT package, version FROM inventory ORDER BY 1, 2").fetchall()
        save(cache, json.dumps(pairs))
    except Exception as error:
        log.warning("database unavailable, using cached watchlist: %s", type(error).__name__)
        pairs = load(cache, [])
    return [tuple(p) for p in pairs][: transform.MAX_PAIRS]


def run(root, inbox):
    for name in ("raw", "pending", "state"):
        (root / name).mkdir(parents=True, exist_ok=True)
    with open(root / "state" / "lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log.info("previous run still active, skipping")
            return
        try_republish(root)
        seen = load(root / "state" / "inbox.json", {})
        scan_inbox(root, inbox, seen)
        save(root / "state" / "inbox.json", json.dumps(seen))
        try_republish(root)
        registry = CollectorRegistry()
        deferred_gauge = Gauge("ingestor_lookups_deferred", "Due lookups left", ["source"], registry=registry)
        breaker_gauge = Gauge("ingestor_breaker_open", "Breaker open", ["source"], registry=registry)
        time.sleep(float(os.environ.get("INVENTORY_WAIT", "5")))  # let workers load a new inventory
        pairs = watchlist(root)
        state = load(root / "state" / "lookups.json", {})
        session = requests.Session()
        for source in ("pypi", "osv"):
            lines, deferred, is_open = lookups(session, source, pairs, state)
            for start in range(0, len(lines), BATCH):
                stage(root, source, lines[start:start + BATCH])
            save(root / "state" / "lookups.json", json.dumps(state))
            deferred_gauge.labels(source).set(deferred)
            breaker_gauge.labels(source).set(is_open)
            log.info("%s: %d fetched, %d deferred", source, len(lines), deferred)
        try_republish(root)
        Gauge("ingestor_last_run_timestamp_seconds", "Last completed run", registry=registry).set_to_current_time()
        try:
            push_to_gateway(os.environ.get("PUSHGATEWAY_URL", ""), job="ingestor", registry=registry)
        except Exception as error:
            log.warning("could not push metrics: %s", type(error).__name__)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    logging.getLogger("pika").setLevel(logging.WARNING)
    run(Path(os.environ.get("STAGING_DIR", "/staging")), Path(os.environ.get("INBOX_DIR", "/inbox")))
