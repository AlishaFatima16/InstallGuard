import json
import random
from datetime import timedelta

import httpx
import pytest

from installguard.ingestor.clients import Breaker, HttpFetcher, fetch_osv, fetch_pypi
from installguard.ingestor.lock import RunLock
from installguard.ingestor.run import Ingestor
from installguard.ingestor.state import FetchState, backoff_delay
from installguard.staging import read_json
from installguard.timeutil import parse_iso, utcnow
from installguard.worker.transform import read_batch_file, transform


class FakePublisher:
    def __init__(self, accept=10**9):
        self.accept = accept
        self.sent = []

    def publish(self, message):
        if len(self.sent) >= self.accept:
            return False  # e.g. batches.raw full (reject-publish)
        self.sent.append(message)
        return True

    def close(self):
        pass


def make_handler(osv_fail=False, pypi_status=None):
    calls = {"osv": 0, "pypi": 0}

    def handler(request: httpx.Request):
        if request.url.host == "osv.test":
            calls["osv"] += 1
            if osv_fail:
                raise httpx.ConnectError("unreachable", request=request)
            body = json.loads(request.content)
            name = body["package"]["name"]
            vulns = [{"id": f"GHSA-{name}", "aliases": [f"CVE-2020-{len(name)}"], "modified": "2024-01-01T00:00:00Z"}]
            return httpx.Response(200, json={"vulns": vulns} if name == "requests" else {})
        calls["pypi"] += 1
        parts = request.url.path.split("/")
        name = parts[2]
        if pypi_status:
            return httpx.Response(pypi_status)
        if name == "ghost":
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(200, json={"info": {"name": name, "version": parts[3], "yanked": False}})

    return handler, calls


def make_ingestor(cfg, pairs, publisher=None, handler=None, watchlist_error=False):
    handler = handler or make_handler()[0]
    client = httpx.Client(transport=httpx.MockTransport(handler))

    def reader(_cfg):
        if watchlist_error:
            raise RuntimeError("postgres down")
        return list(pairs)

    pub = publisher if publisher is not None else FakePublisher()
    return Ingestor(cfg, http_client=client, publisher_factory=lambda: pub, watchlist_reader=reader,
                    sleep=lambda s: None, rng=random.Random(1)), pub


# ------------------------------------------------------------------- state
def test_backoff_doubles_with_jitter_and_caps():
    rng = random.Random(0)
    base, cap = timedelta(minutes=15), timedelta(hours=6)
    for failures, nominal in [(1, 15), (2, 30), (3, 60), (5, 240), (10, 360)]:
        d = backoff_delay(failures, base, cap, rng).total_seconds() / 60
        assert nominal * 0.9 <= d <= nominal * 1.1


def test_due_selection_order_and_budget(tmp_path):
    st = FetchState(tmp_path / "s.json")
    now = utcnow()
    rng = random.Random(0)
    st.record_success("osv", "fresh", "1.0", now - timedelta(hours=1))
    st.record_success("osv", "stale", "1.0", now - timedelta(hours=7))
    st.record_failure("osv", "failed", "1.0", now - timedelta(hours=1), "x", timedelta(minutes=15), timedelta(hours=6), rng)
    st.record_failure("osv", "waiting", "1.0", now, "x", timedelta(minutes=15), timedelta(hours=6), rng)
    pairs = [("fresh", "1.0"), ("stale", "1.0"), ("failed", "1.0"), ("waiting", "1.0"), ("new", "1.0")]
    sel = st.select_due("osv", pairs, now, timedelta(hours=6), limit=10)
    assert sel.selected == [("new", "1.0"), ("failed", "1.0"), ("stale", "1.0")]
    sel = st.select_due("osv", pairs, now, timedelta(hours=6), limit=2)
    assert sel.selected == [("new", "1.0"), ("failed", "1.0")] and sel.over_budget == 1


# ------------------------------------------------------------------ clients
def test_retries_with_retry_after_then_succeeds():
    responses = [httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(503), httpx.Response(200, json={})]
    sleeps = []
    client = httpx.Client(transport=httpx.MockTransport(lambda r: responses.pop(0)))
    f = HttpFetcher(client, retries=2, sleep=sleeps.append, rng=random.Random(0))
    resp, err = f.request("GET", "https://pypi.test/x")
    assert resp.status_code == 200 and err is None
    assert sleeps[0] == 7 and len(sleeps) == 2


def test_gives_up_after_two_retries():
    calls = []

    def handler(r):
        calls.append(1)
        return httpx.Response(500)

    f = HttpFetcher(httpx.Client(transport=httpx.MockTransport(handler)), retries=2, sleep=lambda s: None)
    resp, err = f.request("GET", "https://pypi.test/x")
    assert err == "HTTP 500" and len(calls) == 3


def test_pypi_404_is_a_successful_lookup():
    f = HttpFetcher(httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))), sleep=lambda s: None)
    res = fetch_pypi(f, "https://pypi.test/pypi", "ghost", "1.0")
    assert res.ok and res.records[0]["status"] == 404


def test_osv_follows_page_tokens():
    pages = [{"vulns": [{"id": "A"}], "next_page_token": "t1"}, {"vulns": [{"id": "B"}]}]
    seen_tokens = []

    def handler(request):
        seen_tokens.append(json.loads(request.content).get("page_token"))
        return httpx.Response(200, json=pages.pop(0))

    f = HttpFetcher(httpx.Client(transport=httpx.MockTransport(handler)), sleep=lambda s: None)
    res = fetch_osv(f, "https://osv.test/v1/query", "requests", "2.19.1")
    assert res.ok and len(res.records) == 2 and seen_tokens == [None, "t1"]


def test_breaker_opens_after_three_consecutive_failures():
    b = Breaker(3)
    for ok in (False, False, True, False, False):
        b.record(ok)
    assert not b.open
    b.record(False)
    assert b.open


# ---------------------------------------------------------------------- run
def test_run_stages_batches_and_publishes(cfg, staging):
    (cfg.inbox_dir / "demo.csv").write_text("project,ecosystem,package,version\ndemo,PyPI,requests,2.19.1\n")
    pairs = [("requests", "2.19.1"), ("ghost", "1.0")] + [(f"pkg{i}", "1.0") for i in range(10)]
    ing, pub = make_ingestor(cfg, pairs)
    rep = ing.run()

    # 1 CSV batch + 2 OSV batches (10 + 2) + 2 PyPI batches
    assert rep.inbox_staged == 1 and rep.sources["osv"].batches == 2 and rep.sources["pypi"].batches == 2
    assert rep.batches_published == 5 and rep.pending_after == 0
    assert list(staging.pending.glob("*.json")) == []
    # Raw files are complete, checksummed and readable by the worker.
    for msg in pub.sent:
        records = read_batch_file(staging.resolve(msg["path"]), msg["sha256"])
        transform(msg["source"], records)
    # A second run right away fetches nothing (nothing is due) and does not restage the CSV.
    ing2, pub2 = make_ingestor(cfg, pairs)
    rep2 = ing2.run()
    assert rep2.batches_staged == 0 and pub2.sent == []
    assert read_json(staging.state / "last_run.json")["batches_staged"] == 0


def test_lookup_budget_is_40_per_api(cfg):
    pairs = [(f"pkg{i}", "1.0") for i in range(100)]
    ing, _ = make_ingestor(cfg, pairs)
    rep = ing.run()
    for source in ("osv", "pypi"):
        s = rep.sources[source]
        assert s.fetched_ok == 40 and s.over_budget == 60 and s.batches == 4


def test_breaker_opens_and_defers_and_keeps_old_evidence(cfg, staging):
    handler, calls = make_handler(osv_fail=True)
    pairs = [(f"pkg{i}", "1.0") for i in range(10)]
    ing, _ = make_ingestor(cfg, pairs, handler=handler)
    rep = ing.run()
    osv = rep.sources["osv"]
    assert osv.breaker_open and osv.failed == 3 and osv.deferred_breaker == 7
    assert calls["osv"] == 9  # 3 lookups x (1 try + 2 retries)
    assert rep.sources["pypi"].fetched_ok == 10  # PyPI unaffected
    st = FetchState(staging.state / "fetch_state.json")
    e = st.entry("osv", "pkg0", "1.0")
    assert e["failures"] == 1
    retry_in = parse_iso(e["next_retry_at"]) - utcnow()
    assert timedelta(minutes=13) < retry_in < timedelta(minutes=17)

    # Source restored: next run sends at most 40 lookups (no spike); failed ones wait for backoff.
    handler_ok, calls_ok = make_handler()
    ing2, _ = make_ingestor(cfg, pairs, handler=handler_ok)
    rep2 = ing2.run()
    assert rep2.sources["osv"].fetched_ok == 7  # the 7 deferred (never attempted) lookups
    assert calls_ok["osv"] <= 40


def test_full_queue_keeps_markers_and_republishes_oldest_first(cfg, staging):
    pairs = [(f"pkg{i}", "1.0") for i in range(30)]
    ing, pub = make_ingestor(cfg, pairs, publisher=FakePublisher(accept=2))
    rep = ing.run()
    assert rep.batches_staged == 6 and rep.batches_published == 2 and rep.pending_after == 4
    leftover = [m["batch_id"] for m in staging.pending_messages()]

    ing2, pub2 = make_ingestor(cfg, pairs)  # broker has room again
    rep2 = ing2.run()
    assert rep2.republished == 4 and [m["batch_id"] for m in pub2.sent] == leftover
    assert rep2.pending_after == 0


def test_rabbitmq_down_keeps_staging(cfg, staging):
    def broken():
        raise ConnectionError("rabbitmq down")

    client = httpx.Client(transport=httpx.MockTransport(make_handler()[0]))
    ing = Ingestor(cfg, http_client=client, publisher_factory=broken,
                   watchlist_reader=lambda c: [("requests", "2.19.1")], sleep=lambda s: None)
    rep = ing.run()
    assert rep.batches_staged == 2 and rep.batches_published == 0 and rep.pending_after == 2


def test_watchlist_cache_used_when_postgres_is_down(cfg):
    ing, _ = make_ingestor(cfg, [("requests", "2.19.1")])
    ing.run()
    ing2, _ = make_ingestor(cfg, [], watchlist_error=True)
    rep = ing2.run()
    assert rep.watchlist_from_cache and rep.watchlist_pairs == 1


def test_overlapping_run_is_blocked(cfg, staging):
    lock = RunLock(staging.state / "ingestor.lock")
    assert lock.acquire()
    try:
        ing, pub = make_ingestor(cfg, [("requests", "2.19.1")])
        rep = ing.run()
        assert rep.skipped_locked and pub.sent == []
    finally:
        lock.release()


def test_changed_csv_is_restaged(cfg):
    path = cfg.inbox_dir / "demo.csv"
    path.write_text("project,ecosystem,package,version\ndemo,PyPI,requests,2.19.1\n")
    ing, _ = make_ingestor(cfg, [])
    assert ing.run().inbox_staged == 1
    path.write_text("project,ecosystem,package,version\ndemo,PyPI,requests,2.32.0\n")
    ing2, _ = make_ingestor(cfg, [])
    assert ing2.run().inbox_staged == 1
