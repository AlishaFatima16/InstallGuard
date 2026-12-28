"""Worker delivery handling: ack after commit, poison -> DLQ, DB outage hold, Redis failure."""

import json
import random
from types import SimpleNamespace

import psycopg
import pytest

from installguard.worker import metrics as m
from installguard.worker.consumer import Worker

from conftest import VULN_GHSA, csv_record, osv_record

INVENTORY = "project,ecosystem,package,version\ndemo-portal,PyPI,requests,2.19.1\n"


class FakeChannel:
    def __init__(self):
        self.acks, self.nacks = [], []

    def basic_ack(self, tag):
        self.acks.append(tag)

    def basic_nack(self, tag, requeue=True):
        self.nacks.append((tag, requeue))


class FakeRedis:
    def __init__(self, fail=False):
        self.fail = fail
        self.published = []

    def publish(self, channel, data):
        if self.fail:
            raise ConnectionError("redis down")
        self.published.append((channel, json.loads(data)))


def deliver(worker, message, delivery_count=0, tag=1):
    ch = FakeChannel()
    props = SimpleNamespace(headers={"x-delivery-count": delivery_count} if delivery_count else None)
    outcome = worker.handle(ch, SimpleNamespace(delivery_tag=tag), props, json.dumps(message).encode())
    return outcome, ch


@pytest.fixture
def worker(cfg, pg_url, db):
    w = Worker(cfg, redis_client=FakeRedis(), rng=random.Random(0))
    w._sleep = lambda s: None
    yield w
    if w.db is not None:
        w.db.close()


def test_batch_committed_then_acked_and_events_pushed(worker, staging):
    worker.handle  # noqa: B018
    msg = staging.write_batch("csv", [csv_record(INVENTORY)])
    outcome, ch = deliver(worker, msg)
    assert outcome == "done" and ch.acks == [1] and ch.nacks == []

    msg = staging.write_batch("osv", [osv_record("requests", "2.19.1", [VULN_GHSA])])
    outcome, ch = deliver(worker, msg)
    assert outcome == "done" and ch.acks == [1]
    events = [e for _, e in worker._redis.published]
    alerts = [e["alert"] for e in events if e["type"] == "alert"]
    assert [(a["project"], a["group_key"]) for a in alerts] == [("demo-portal", "CVE-2018-18074")]
    assert any(e["type"] == "batch" for e in events)

    # Redelivery of the same message: skipped, acked, no new events.
    n = len(worker._redis.published)
    outcome, ch = deliver(worker, msg, delivery_count=1)
    assert outcome == "skipped" and ch.acks == [1] and len(worker._redis.published) == n


def test_poison_batch_goes_to_dlq_on_third_delivery(worker, staging, db):
    msg = staging.write_batch("osv", [osv_record("requests", "2.19.1", [VULN_GHSA])])
    with open(staging.resolve(msg["path"]), "ab") as fh:
        fh.write(b"{corrupt\n")  # sha256 no longer matches

    assert deliver(worker, msg, 0)[0] == "retry"
    assert deliver(worker, msg, 1)[0] == "retry"
    outcome, ch = deliver(worker, msg, 2)
    assert outcome == "dead" and ch.nacks == [(1, False)]
    row = db.execute("SELECT status, attempts, error FROM batches WHERE batch_id=%s", (msg["batch_id"],)).fetchone()
    db.commit()
    assert row[0] == "failed" and row[1] == 3 and "sha256" in row[2]
    assert staging.resolve(msg["path"]).exists()  # raw file kept


def test_malformed_message_is_poison(worker):
    ch = FakeChannel()
    outcome = worker.handle(ch, SimpleNamespace(delivery_tag=9), SimpleNamespace(headers=None), b"not json")
    assert outcome == "retry" and ch.nacks == [(9, True)]


def test_postgres_outage_holds_message_without_using_attempts(worker, staging, monkeypatch):
    msg = staging.write_batch("csv", [csv_record(INVENTORY)])
    real_connect = worker._connect_db
    failures = {"left": 3}
    sleeps = []
    worker._sleep = sleeps.append

    def flaky():
        if failures["left"]:
            failures["left"] -= 1
            raise psycopg.OperationalError("connection refused")
        return real_connect()

    monkeypatch.setattr(worker, "_connect_db", flaky)
    outcome, ch = deliver(worker, msg)
    assert outcome == "done" and ch.acks == [1] and ch.nacks == []
    assert len(sleeps) == 3 and sleeps[1] > sleeps[0]  # backoff grows
    assert m.WORKER_DB_UP._value.get() == 1


def test_redis_down_still_commits(worker, staging, db):
    worker._redis = FakeRedis(fail=True)
    before = m.EVENTS_FAILED._value.get()
    msg = staging.write_batch("csv", [csv_record(INVENTORY)])
    outcome, ch = deliver(worker, msg)
    assert outcome == "done" and ch.acks == [1]
    assert m.EVENTS_FAILED._value.get() == before + 1
    assert db.execute("SELECT count(*) FROM inventory").fetchone()[0] == 1
