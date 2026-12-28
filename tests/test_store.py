"""Database behaviour: newer wins, no duplicates, alias merging, idempotent replay."""

from installguard.staging import new_batch_id
from installguard.worker import store
from installguard.worker.transform import transform

from conftest import VULN_GHSA, VULN_OTHER, VULN_PYSEC, csv_record, osv_record, pypi_record

INVENTORY = (
    "project,ecosystem,package,version\n"
    "demo-portal,PyPI,requests,2.19.1\n"
    "ml-service,PyPI,requests,2.19.1\n"
    "ml-service,PyPI,flask-securex,1.0\n"
    "data-cli,PyPI,numpy,2.1.0\n"
)


def apply(db, source, records, batch_id=None):
    batch_id = batch_id or new_batch_id(source)
    msg = {"batch_id": batch_id, "source": source, "path": f"raw/{batch_id}.jsonl", "sha256": "x"}
    return store.apply_batch(db, msg, transform(source, records), attempts=1)


def scalar(db, sql, *params):
    v = db.execute(sql, params).fetchone()[0]
    db.commit()
    return v


def status_of(db, project, package):
    return scalar(db, "SELECT status FROM project_findings WHERE project=%s AND package=%s", project, package)


def test_end_to_end_statuses_and_alerts(db):
    apply(db, "csv", [csv_record(INVENTORY)])
    assert status_of(db, "demo-portal", "requests") == "pending"

    out = apply(db, "osv", [osv_record("requests", "2.19.1", [VULN_GHSA, VULN_PYSEC, VULN_OTHER]),
                            osv_record("numpy", "2.1.0", []),
                            osv_record("flask-securex", "1.0", [])])
    # 2 projects x 2 advisory groups (GHSA+PYSEC of CVE-2018-18074 merged) = 4 alerts
    assert len(out.new_alerts) == 4
    assert {a["group_key"] for a in out.new_alerts} == {"CVE-2018-18074", "CVE-2024-47081"}
    assert scalar(db, "SELECT count(*) FROM advisories") == 3

    out = apply(db, "pypi", [pypi_record("flask-securex", "1.0", status=404),
                             pypi_record("numpy", "2.1.0")])
    assert [(a["project"], a["kind"]) for a in out.new_alerts] == [("ml-service", "not_found")]
    assert out.new_alerts[0]["evidence_source"] == "pypi"

    assert status_of(db, "demo-portal", "requests") == "vulnerable"
    assert status_of(db, "ml-service", "flask-securex") == "not_found"
    assert status_of(db, "data-cli", "numpy") == "no_advisory"


def test_replay_is_idempotent(db):
    csv_id, osv_id = new_batch_id("csv"), new_batch_id("osv")
    apply(db, "csv", [csv_record(INVENTORY)], csv_id)
    apply(db, "osv", [osv_record("requests", "2.19.1", [VULN_GHSA, VULN_OTHER])], osv_id)
    before = scalar(db, "SELECT count(*) FROM alerts"), scalar(db, "SELECT count(*) FROM affected")

    assert store.is_done(db, osv_id)
    again = apply(db, "osv", [osv_record("requests", "2.19.1", [VULN_GHSA, VULN_OTHER])], osv_id)
    assert again.skipped and again.new_alerts == []
    # A different batch with the same evidence creates no new alerts either.
    other = apply(db, "osv", [osv_record("requests", "2.19.1", [VULN_GHSA, VULN_OTHER],
                                         fetched_at="2026-12-08T11:00:00Z")])
    assert other.new_alerts == []
    assert (scalar(db, "SELECT count(*) FROM alerts"), scalar(db, "SELECT count(*) FROM affected")) == before


def test_order_does_not_matter_for_alerts(db):
    # Evidence first, inventory later: alerts are created when the inventory arrives.
    apply(db, "osv", [osv_record("requests", "2.19.1", [VULN_GHSA])])
    out = apply(db, "csv", [csv_record(INVENTORY)])
    assert {(a["project"], a["group_key"]) for a in out.new_alerts} == {
        ("demo-portal", "CVE-2018-18074"), ("ml-service", "CVE-2018-18074")}


def test_newer_wins_for_pair_state(db):
    apply(db, "csv", [csv_record(INVENTORY)])
    apply(db, "osv", [osv_record("requests", "2.19.1", [VULN_GHSA], fetched_at="2026-12-08T12:00:00Z")])
    # An older batch replayed late (advisory list empty) must not erase the newer evidence.
    out = apply(db, "osv", [osv_record("requests", "2.19.1", [], fetched_at="2026-12-08T09:00:00Z")])
    assert out.stale == 1
    assert status_of(db, "demo-portal", "requests") == "vulnerable"
    # A newer answer replaces the affected set.
    apply(db, "osv", [osv_record("requests", "2.19.1", [], fetched_at="2026-12-08T13:00:00Z")])
    assert status_of(db, "demo-portal", "requests") == "no_advisory"
    # Alerts stay in history.
    assert scalar(db, "SELECT count(*) FROM alerts") == 2


def test_failed_lookup_never_erases_evidence(db):
    apply(db, "csv", [csv_record(INVENTORY)])
    apply(db, "pypi", [pypi_record("flask-securex", "1.0", status=404, fetched_at="2026-12-08T10:00:00Z")])
    apply(db, "pypi", [pypi_record("flask-securex", "1.0", error="ConnectTimeout", fetched_at="2026-12-08T11:00:00Z")])
    assert status_of(db, "ml-service", "flask-securex") == "not_found"
    assert scalar(db, "SELECT last_error FROM package_versions WHERE package='flask-securex'") == "pypi: ConnectTimeout"
    # A later success clears the error.
    apply(db, "pypi", [pypi_record("flask-securex", "1.0", status=404, fetched_at="2026-12-08T12:00:00Z")])
    assert scalar(db, "SELECT last_error FROM package_versions WHERE package='flask-securex'") is None


def test_failed_first_lookup_shows_failed(db):
    apply(db, "csv", [csv_record(INVENTORY)])
    apply(db, "osv", [osv_record("numpy", "2.1.0", error="HTTP 503")])
    assert status_of(db, "data-cli", "numpy") == "failed"


def test_newer_wins_for_inventories(db):
    apply(db, "csv", [csv_record("project,ecosystem,package,version\ndemo,PyPI,requests,2.19.1\n",
                                 fetched_at="2026-12-08T12:00:00Z")])
    out = apply(db, "csv", [csv_record("project,ecosystem,package,version\ndemo,PyPI,flask,0.12.2\n",
                                       fetched_at="2026-12-08T08:00:00Z")])
    assert out.stale == 1
    assert scalar(db, "SELECT package FROM inventory WHERE project='demo'") == "requests"
    apply(db, "csv", [csv_record("project,ecosystem,package,version\ndemo,PyPI,flask,0.12.2\n",
                                 fetched_at="2026-12-08T13:00:00Z")])
    assert scalar(db, "SELECT package FROM inventory WHERE project='demo'") == "flask"


def test_rejects_are_stored_with_reasons(db):
    body = "project,ecosystem,package,version\nx,npm,left-pad,1.3.0\nx,PyPI,pandas,>=2.0\nx,PyPI,click,8.1.7\n"
    bid = new_batch_id("csv")
    out = apply(db, "csv", [csv_record(body)], bid)
    assert out.rejects == 2
    rows = db.execute("SELECT row_no, reason FROM rejects WHERE batch_id=%s ORDER BY row_no", (bid,)).fetchall()
    db.commit()
    assert [r[0] for r in rows] == [2, 3]


def test_watchlist_capped_at_max_pairs(db):
    lines = "".join(f"big,PyPI,pkg{i},1.0\n" for i in range(105))
    bid = new_batch_id("csv")
    msg = {"batch_id": bid, "source": "csv", "path": f"raw/{bid}.jsonl", "sha256": "x"}
    result = transform("csv", [csv_record("project,ecosystem,package,version\n" + lines)])
    out = store.apply_batch(db, msg, result, attempts=1, max_pairs=100)
    assert scalar(db, "SELECT count(*) FROM inventory") == 100
    assert out.rejects == 5


def test_record_failure_marks_failed_but_never_undoes_done(db):
    bid = new_batch_id("osv")
    msg = {"batch_id": bid, "source": "osv", "path": f"raw/{bid}.jsonl", "sha256": "x"}
    store.record_failure(db, msg, 1, "bad json", final=False)
    assert scalar(db, "SELECT status FROM batches WHERE batch_id=%s", bid) == "processing"
    store.record_failure(db, msg, 3, "bad json", final=True)
    assert scalar(db, "SELECT status FROM batches WHERE batch_id=%s", bid) == "failed"


def test_concurrent_inventory_and_evidence_never_miss_an_alert(db, pg_url):
    """A project adopts an already known pair while another worker stores its first advisory.

    Neither transaction can see the other's uncommitted rows, so without the
    batch lock both would derive zero alerts.
    """
    import threading
    import time

    import psycopg

    header = "project,ecosystem,package,version\n"
    apply(db, "csv", [csv_record(header + "old,PyPI,requests,2.19.1\n")])
    db.commit()
    created = []

    def store_evidence():
        with psycopg.connect(pg_url) as conn:
            created.extend(apply(conn, "osv", [osv_record("requests", "2.19.1", [VULN_GHSA])]).new_alerts)

    other = threading.Thread(target=store_evidence)
    with psycopg.connect(pg_url) as conn, conn.transaction():  # held open: not committed yet
        created.extend(apply(conn, "csv", [csv_record(header + "new,PyPI,requests,2.19.1\n")]).new_alerts)
        other.start()
        time.sleep(1)
    other.join()
    assert {a["project"] for a in created} == {"old", "new"}
