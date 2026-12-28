"""REST snapshot and acknowledge endpoints."""

import json

import pytest
from fastapi.testclient import TestClient

from installguard.staging import atomic_write_json, new_batch_id
from installguard.worker import store
from installguard.worker.transform import transform

from conftest import VULN_GHSA, VULN_OTHER, VULN_PYSEC, csv_record, osv_record, pypi_record


def apply(db, source, records):
    bid = new_batch_id(source)
    msg = {"batch_id": bid, "source": source, "path": f"raw/{bid}.jsonl", "sha256": "x"}
    return store.apply_batch(db, msg, transform(source, records), attempts=1)


@pytest.fixture
def client(cfg, pg_url, db, staging):
    import installguard.api.main as main
    from installguard.config import load_settings

    main.cfg = load_settings()  # pick up DATABASE_URL / STAGING_DIR from the test env
    inv = ("project,ecosystem,package,version\n"
           "demo-portal,PyPI,requests,2.19.1\nml-service,PyPI,requests,2.19.1\n"
           "ml-service,PyPI,flask-securex,1.0\ndata-cli,PyPI,attrs,21.1.0\n"
           "data-cli,PyPI,numpy,2.1.0\nweb-api,PyPI,urllib3,2.2.2\n")
    apply(db, "csv", [csv_record(inv)])
    apply(db, "osv", [osv_record("requests", "2.19.1", [VULN_GHSA, VULN_PYSEC, VULN_OTHER]),
                      osv_record("numpy", "2.1.0", []), osv_record("attrs", "21.1.0", []),
                      osv_record("flask-securex", "1.0", [])])
    apply(db, "pypi", [pypi_record("flask-securex", "1.0", status=404),
                       pypi_record("attrs", "21.1.0", yanked=True, reason="Installable but not importable"),
                       pypi_record("numpy", "2.1.0")])
    atomic_write_json(staging.state / "last_run.json", {
        "finished_at": "2026-12-08T10:05:00Z", "pending_after": 0, "publish_ok": True,
        "sources": {"osv": {"breaker_open": False, "deferred_breaker": 0, "over_budget": 0},
                    "pypi": {"breaker_open": False, "deferred_breaker": 0, "over_budget": 2}}})
    return TestClient(main.app)


def test_snapshot_matches_dashboard_figures(client):
    snap = client.get("/api/snapshot").json()
    s = snap["summary"]
    assert (s["projects"], s["affected_projects"], s["advisory_groups"]) == (4, 3, 2)
    assert (s["not_found"], s["yanked"]) == (1, 1)
    statuses = {(f["project"], f["package"]): f["status"] for f in snap["findings"]}
    assert statuses == {
        ("demo-portal", "requests"): "vulnerable", ("ml-service", "requests"): "vulnerable",
        ("ml-service", "flask-securex"): "not_found", ("data-cli", "attrs"): "yanked",
        ("data-cli", "numpy"): "no_advisory", ("web-api", "urllib3"): "pending",
    }
    assert snap["findings"][0]["status"] == "vulnerable"  # highest risk first
    evid = {f["package"]: f["evidence"] for f in snap["findings"]}
    assert evid["flask-securex"] == "PyPI 404" and evid["numpy"] == "empty OSV response"
    assert snap["ingest"]["lookups_deferred"] == 2 and not snap["ingest"]["any_breaker_open"]
    assert len(snap["alerts"]) == 6  # 2 projects x 2 CVE groups + not found + yanked


def test_filters(client):
    snap = client.get("/api/snapshot", params={"project": "ml-service", "status": "not_found"}).json()
    assert [(f["project"], f["package"]) for f in snap["findings"]] == [("ml-service", "flask-securex")]
    assert client.get("/api/snapshot", params={"status": "bogus"}).status_code == 422


def test_yanked_filter_includes_vulnerable_yanked_releases(client, db):
    apply(db, "osv", [osv_record("attrs", "21.1.0", [VULN_OTHER], fetched_at="2026-12-08T11:00:00Z")])
    snap = client.get("/api/snapshot", params={"status": "yanked"}).json()
    assert [(f["package"], f["status"], f["yanked"]) for f in snap["findings"]] == [("attrs", "vulnerable", True)]
    assert snap["summary"]["yanked"] == 1


def test_acknowledge_moves_alert_to_history(client):
    alerts = client.get("/api/alerts").json()
    first = alerts[0]["alert_id"]
    assert client.post(f"/api/alerts/{first}/ack").status_code == 200
    open_ids = [a["alert_id"] for a in client.get("/api/alerts").json()]
    assert first not in open_ids
    history = client.get("/api/alerts", params={"include_acknowledged": "true"}).json()
    assert any(a["alert_id"] == first and a["acknowledged_at"] for a in history)
    assert client.post("/api/alerts/999999/ack").status_code == 404


def test_batches_and_health(client):
    batches = client.get("/api/batches").json()
    assert len(batches) == 3 and all(b["status"] == "done" for b in batches)
    assert client.get("/api/health").json()["db"] is True


def test_websocket_hello(client):
    with client.websocket_connect("/ws") as ws:
        hello = json.loads(ws.receive_text())
        assert hello["type"] == "hello"
