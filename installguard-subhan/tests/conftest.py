"""Shared fixtures. Database tests run against an embedded PostgreSQL 16 (pgserver)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import psycopg
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from installguard.config import load_settings  # noqa: E402
from installguard.staging import Staging  # noqa: E402

TABLES = "alerts, affected, advisories, inventory, projects, package_versions, rejects, batches"


@pytest.fixture(scope="session")
def pg_url(tmp_path_factory):
    pgserver = pytest.importorskip("pgserver")
    srv = pgserver.get_server(str(tmp_path_factory.mktemp("pg")), cleanup_mode="stop")
    url = srv.get_uri()
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute("DROP DATABASE IF EXISTS installguard_test")
        conn.execute("CREATE DATABASE installguard_test")
    test_url = url.rsplit("/", 1)[0] + "/installguard_test"
    with psycopg.connect(test_url, autocommit=True) as conn:
        conn.execute((ROOT / "db" / "schema.sql").read_text(encoding="utf-8"))
    yield test_url
    srv.cleanup()


@pytest.fixture
def db(pg_url):
    with psycopg.connect(pg_url, autocommit=True) as conn:
        conn.execute(f"TRUNCATE {TABLES} RESTART IDENTITY CASCADE")
    conn = psycopg.connect(pg_url)
    yield conn
    conn.close()


@pytest.fixture
def cfg(tmp_path, monkeypatch, request):
    monkeypatch.setenv("STAGING_DIR", str(tmp_path / "staging"))
    monkeypatch.setenv("INBOX_DIR", str(tmp_path / "inbox"))
    monkeypatch.setenv("PYPI_URL", "https://pypi.test/pypi")
    monkeypatch.setenv("OSV_URL", "https://osv.test/v1/query")
    if "pg_url" in request.fixturenames:
        monkeypatch.setenv("DATABASE_URL", request.getfixturevalue("pg_url"))
    (tmp_path / "inbox").mkdir()
    return load_settings()


@pytest.fixture
def staging(cfg):
    return Staging(cfg.staging_dir).ensure()


# ------------------------------------------------------------------ builders
def osv_record(package, version, vulns=None, fetched_at="2026-12-08T10:00:00Z", status=200,
               error=None, page=0, next_token=None, body=None):
    if body is None and status == 200 and error is None:
        payload = {"vulns": vulns} if vulns else {}
        if next_token:
            payload["next_page_token"] = next_token
        body = json.dumps(payload)
    return {
        "lookup": {"package": package, "version": version},
        "request": {"method": "POST", "url": "https://osv.test/v1/query"},
        "page": page, "status": status if error is None else None,
        "fetched_at": fetched_at, "body": body, "error": error,
    }


def pypi_record(package, version, status=200, yanked=False, reason=None,
                fetched_at="2026-12-08T10:00:00Z", error=None, body=None):
    if body is None and status == 200 and error is None:
        body = json.dumps({"info": {"name": package, "version": version, "yanked": yanked, "yanked_reason": reason}})
    elif body is None and status == 404:
        body = '{"message": "Not Found"}'
    return {
        "lookup": {"package": package, "version": version},
        "request": {"method": "GET", "url": f"https://pypi.test/pypi/{package}/{version}/json"},
        "page": 0, "status": status if error is None else None,
        "fetched_at": fetched_at, "body": body, "error": error,
    }


def csv_record(body, fetched_at="2026-12-08T10:00:00Z", file="inv.csv"):
    return {"file": file, "fetched_at": fetched_at, "body": body}


VULN_GHSA = {"id": "GHSA-x84v-xcm2-53pg", "aliases": ["CVE-2018-18074", "PYSEC-2018-28"],
             "summary": "Requests leaks Authorization header on redirect", "modified": "2024-01-01T00:00:00Z"}
VULN_PYSEC = {"id": "PYSEC-2018-28", "aliases": ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"],
              "modified": "2024-01-01T00:00:00Z"}
VULN_OTHER = {"id": "GHSA-9hjg-9r4m-mvj7", "aliases": ["CVE-2024-47081"],
              "summary": ".netrc credentials leak", "modified": "2025-06-01T00:00:00Z"}
