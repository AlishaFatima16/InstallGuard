"""One ingestor run (proposal section 4, steps 1-3).

1. Take the run lock (a second, overlapping run exits at once).
2. Republish leftover pending/ markers, oldest first, at most 50.
3. Stage new or changed CSV files from the inbox, one batch per file.
4. Read the watchlist from PostgreSQL (cached copy if it is down).
5. Fetch due lookups only, at most 40 per API, 10 lookups per batch.
6. Publish each staged batch; the marker is removed after a publisher confirm.
7. Push run metrics to the Pushgateway and exit.

The ingestor never cleans data: workers do all validation.
"""

from __future__ import annotations

import base64
import logging
import random
import time
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from typing import Callable

import httpx

from ..config import Settings
from ..staging import Staging, atomic_write_json, read_json, sha256_hex
from ..timeutil import to_iso, utcnow
from .clients import Breaker, HttpFetcher, fetch_osv, fetch_pypi
from .lock import RunLock
from .state import FetchState

log = logging.getLogger("installguard.ingestor")

MAX_CSV_BYTES = 1_000_000


@dataclass
class SourceReport:
    fetched_ok: int = 0
    failed: int = 0
    deferred_breaker: int = 0
    over_budget: int = 0
    breaker_open: bool = False
    batches: int = 0


@dataclass
class RunReport:
    started_at: str = ""
    finished_at: str = ""
    skipped_locked: bool = False
    leftover_pending: int = 0
    republished: int = 0
    inbox_staged: int = 0
    watchlist_pairs: int = 0
    watchlist_from_cache: bool = False
    batches_staged: int = 0
    batches_published: int = 0
    pending_after: int = 0
    publish_ok: bool = True
    sources: dict[str, SourceReport] = field(
        default_factory=lambda: {"osv": SourceReport(), "pypi": SourceReport()}
    )
    errors: list[str] = field(default_factory=list)


def read_watchlist_from_db(cfg: Settings) -> list[tuple[str, str]]:
    import psycopg

    with psycopg.connect(cfg.database_url, connect_timeout=5) as conn:
        rows = conn.execute(
            """
            SELECT pv.package, pv.version
            FROM package_versions pv
            WHERE EXISTS (SELECT 1 FROM inventory i
                          WHERE i.package = pv.package AND i.version = pv.version)
            ORDER BY pv.added_at, pv.package, pv.version
            LIMIT %s
            """,
            (cfg.max_pairs,),
        ).fetchall()
    return [(r[0], r[1]) for r in rows]


class Ingestor:
    def __init__(
        self,
        cfg: Settings,
        http_client: httpx.Client | None = None,
        publisher_factory: Callable[[], object] | None = None,
        watchlist_reader: Callable[[Settings], list[tuple[str, str]]] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
    ):
        self.cfg = cfg
        self.staging = Staging(cfg.staging_dir).ensure()
        self.http_client = http_client
        self.publisher_factory = publisher_factory or self._default_publisher
        self.watchlist_reader = watchlist_reader or read_watchlist_from_db
        self.sleep = sleep
        self.rng = rng or random.Random()
        self.publisher = None
        self._publish_blocked = False
        self.report = RunReport()

    # ------------------------------------------------------------------ public
    def run(self) -> RunReport:
        rep = self.report
        rep.started_at = to_iso(utcnow())
        lock = RunLock(self.staging.state / "ingestor.lock")
        if not lock.acquire():
            log.info("another ingestor run holds the lock; exiting")
            rep.skipped_locked = True
            return rep
        own_client = self.http_client is None
        client = self.http_client or httpx.Client(
            headers={"User-Agent": "InstallGuard/1.0 (dependency risk monitor)"}
        )
        try:
            self._open_publisher()
            self._republish_leftovers()
            state = FetchState(self.staging.state / "fetch_state.json")
            self._stage_inbox(state)
            if self.report.inbox_staged and not self._publish_blocked:
                self.sleep(self.cfg.inventory_wait)  # let the workers load the new inventory
            pairs = self._read_watchlist()
            fetcher = HttpFetcher(
                client,
                timeout=self.cfg.http_timeout,
                retries=self.cfg.http_retries,
                sleep=self.sleep,
                rng=self.rng,
            )
            self._collect(state, fetcher, "osv", pairs)
            self._collect(state, fetcher, "pypi", pairs)
        finally:
            rep.pending_after = len(self.staging.pending_messages())
            rep.finished_at = to_iso(utcnow())
            if self.publisher is not None:
                self.publisher.close()
            if own_client:
                client.close()
            self._write_last_run()
            lock.release()
        return rep

    # ------------------------------------------------------------- publishing
    def _default_publisher(self):
        from ..rabbit import Publisher

        return Publisher(self.cfg.rabbitmq_url, self.cfg.queue_max_length, self.cfg.delivery_limit)

    def _open_publisher(self) -> None:
        try:
            self.publisher = self.publisher_factory()
        except Exception as exc:  # noqa: BLE001 - broker down: keep staging
            self._error(f"rabbitmq unavailable: {exc}")
            self.publisher = None
            self._publish_blocked = True

    def _publish(self, message: dict) -> bool:
        if self.publisher is None or self._publish_blocked:
            return False
        try:
            ok = self.publisher.publish(message)
        except Exception as exc:  # noqa: BLE001
            self._error(f"publish failed for {message['batch_id']}: {exc}")
            ok = False
        if ok:
            self.staging.remove_marker(message["batch_id"])
            self.report.batches_published += 1
        else:
            # Queue full or broker gone: stop for this run, keep every marker.
            self._publish_blocked = True
            self.report.publish_ok = False
        return ok

    def _republish_leftovers(self) -> None:
        leftovers = self.staging.pending_messages()
        self.report.leftover_pending = len(leftovers)
        for message in leftovers[: self.cfg.republish_limit]:
            if not self._publish(message):
                break
            self.report.republished += 1
        if self.report.republished < len(leftovers):
            # Older batches still waiting: new ones queue behind them (backpressure).
            self._publish_blocked = True

    # ------------------------------------------------------------------ inbox
    def _stage_inbox(self, state: FetchState) -> None:
        inbox = self.cfg.inbox_dir
        if not inbox.is_dir():
            return
        for path in sorted(inbox.glob("*.csv")):
            if not path.is_file():
                continue
            try:
                stat = path.stat()
                if stat.st_size > MAX_CSV_BYTES:
                    self._error(f"{path.name}: larger than {MAX_CSV_BYTES} bytes, skipped")
                    continue
                data = path.read_bytes()
            except OSError as exc:
                self._error(f"{path.name}: {exc}")
                continue
            digest = sha256_hex(data)
            if state.csv_seen.get(path.name) == digest:
                continue
            record = {
                "file": path.name,
                "fetched_at": to_iso(utcnow()),
                "mtime": to_iso(_from_ts(stat.st_mtime)),
                "size": len(data),
                "sha256": digest,
            }
            try:
                record["body"] = data.decode("utf-8")
            except UnicodeDecodeError:
                record["body"] = None
                record["body_base64"] = base64.b64encode(data).decode("ascii")
            message = self.staging.write_batch("csv", [record])
            state.csv_seen[path.name] = digest
            state.save()
            self.report.inbox_staged += 1
            self.report.batches_staged += 1
            self._publish(message)

    # -------------------------------------------------------------- watchlist
    def _read_watchlist(self) -> list[tuple[str, str]]:
        cache = self.staging.state / "watchlist.json"
        try:
            pairs = self.watchlist_reader(self.cfg)
            atomic_write_json(cache, {"saved_at": to_iso(utcnow()), "pairs": [list(p) for p in pairs]})
        except Exception as exc:  # noqa: BLE001 - postgres down: use the cached copy
            self._error(f"watchlist read failed, using cached copy: {exc}")
            cached = read_json(cache, default={}) or {}
            pairs = [tuple(p) for p in cached.get("pairs", [])]
            self.report.watchlist_from_cache = True
        pairs = pairs[: self.cfg.max_pairs]
        self.report.watchlist_pairs = len(pairs)
        return pairs

    # ------------------------------------------------------------- collection
    def _collect(self, state: FetchState, fetcher: HttpFetcher, source: str, pairs) -> None:
        rep = self.report.sources[source]
        ttl = timedelta(hours=self.cfg.osv_ttl_hours if source == "osv" else self.cfg.pypi_ttl_hours)
        selection = state.select_due(source, pairs, utcnow(), ttl, self.cfg.max_lookups_per_api)
        rep.over_budget = selection.over_budget
        breaker = Breaker(self.cfg.breaker_threshold)
        base = timedelta(minutes=self.cfg.retry_base_minutes)
        cap = timedelta(hours=self.cfg.retry_max_hours)

        records: list[dict] = []
        in_batch = 0
        for index, (package, version) in enumerate(selection.selected):
            if breaker.open:
                rep.deferred_breaker = len(selection.selected) - index
                break
            if source == "osv":
                result = fetch_osv(fetcher, self.cfg.osv_url, package, version)
            else:
                result = fetch_pypi(fetcher, self.cfg.pypi_url, package, version)
            breaker.record(result.ok)
            now = utcnow()
            if result.ok:
                rep.fetched_ok += 1
                state.record_success(source, package, version, now)
            else:
                rep.failed += 1
                state.record_failure(source, package, version, now, result.error or "error", base, cap, self.rng)
            records.extend(result.records)
            in_batch += 1
            if in_batch >= self.cfg.lookups_per_batch:
                self._flush(state, source, records)
                records, in_batch = [], 0
        if records:
            self._flush(state, source, records)
        rep.breaker_open = breaker.open
        if breaker.open:
            self._error(f"{source}: circuit breaker opened after {breaker.threshold} failures in a row")

    def _flush(self, state: FetchState, source: str, records: list[dict]) -> None:
        message = self.staging.write_batch(source, records)
        state.save()  # fetch times are saved only once the raw batch is safely staged
        self.report.sources[source].batches += 1
        self.report.batches_staged += 1
        self._publish(message)

    # ---------------------------------------------------------------- helpers
    def _error(self, text: str) -> None:
        log.warning(text)
        self.report.errors.append(text)

    def _write_last_run(self) -> None:
        try:
            atomic_write_json(self.staging.state / "last_run.json", asdict(self.report))
        except OSError as exc:
            log.warning("could not write last_run.json: %s", exc)


def _from_ts(ts: float):
    from datetime import datetime, timezone

    return datetime.fromtimestamp(ts, tz=timezone.utc)
