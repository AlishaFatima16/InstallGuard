"""Read queries behind the dashboard snapshot."""

from __future__ import annotations

from pathlib import Path

import psycopg
from psycopg.rows import dict_row

from ..staging import read_json

STATUSES = ["vulnerable", "not_found", "yanked", "no_advisory", "failed", "pending"]
STATUS_ORDER = {s: i for i, s in enumerate(STATUSES)}


def evidence_text(f: dict) -> str:
    status = f["status"]
    if status == "vulnerable":
        return ", ".join(f["group_keys"])
    if status == "not_found":
        return "PyPI 404"
    if status == "yanked":
        return "info.yanked" + (f": {f['yanked_reason']}" if f.get("yanked_reason") else "")
    if status == "no_advisory":
        return "empty OSV response"
    if status == "failed":
        return f.get("last_error") or "lookup failed"
    return "first check"


def findings(conn: psycopg.Connection, project=None, package=None, status=None) -> list[dict]:
    clauses, params = [], {}
    if project:
        clauses.append("project = %(project)s")
        params["project"] = project
    if package:
        clauses.append("package = %(package)s")
        params["package"] = package
    if status == "yanked":  # a yanked release may also be vulnerable; still list it
        clauses.append("(status = 'yanked' OR yanked)")
    elif status == "not_found":
        clauses.append("(status = 'not_found' OR pypi_status = 'not_found')")
    elif status:
        clauses.append("status = %(status)s")
        params["status"] = status
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(f"SELECT * FROM project_findings {where}", params)
        rows = cur.fetchall()
    for r in rows:
        r["evidence"] = evidence_text(r)
        r["evidence_batch_id"] = r["osv_batch_id"] if r["status"] == "vulnerable" else (
            r["pypi_batch_id"] if r["status"] in ("not_found", "yanked") else None
        )
    rows.sort(key=lambda r: (STATUS_ORDER.get(r["status"], 99), r["project"], r["package"], r["version"]))
    return rows


def summary(conn: psycopg.Connection) -> dict:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            """
            SELECT
              (SELECT count(*) FROM projects) AS projects,
              (SELECT count(DISTINCT project) FROM project_findings
                WHERE status IN ('vulnerable', 'not_found', 'yanked')) AS affected_projects,
              (SELECT count(DISTINCT adv.group_key)
                 FROM affected a JOIN advisories adv USING (advisory_id)
                WHERE EXISTS (SELECT 1 FROM inventory i
                              WHERE i.package = a.package AND i.version = a.version)) AS advisory_groups,
              (SELECT count(*) FROM pair_status ps WHERE ps.pypi_status = 'not_found'
                  AND EXISTS (SELECT 1 FROM inventory i
                              WHERE i.package = ps.package AND i.version = ps.version)) AS not_found,
              (SELECT count(*) FROM pair_status ps WHERE ps.yanked
                  AND EXISTS (SELECT 1 FROM inventory i
                              WHERE i.package = ps.package AND i.version = ps.version)) AS yanked,
              (SELECT count(DISTINCT (package, version)) FROM inventory) AS pairs,
              (SELECT max(osv_fetched_at) FROM package_versions) AS osv_last,
              (SELECT max(pypi_fetched_at) FROM package_versions) AS pypi_last,
              (SELECT count(*) FROM alerts WHERE acknowledged_at IS NULL) AS open_alerts,
              (SELECT count(*) FROM batches WHERE status = 'failed') AS failed_batches
            """
        )
        return cur.fetchone()


def alerts(conn: psycopg.Connection, include_acknowledged: bool = False, limit: int = 50, project=None) -> list[dict]:
    clauses, params = [], {"limit": limit}
    if not include_acknowledged:
        clauses.append("acknowledged_at IS NULL")
    if project:
        clauses.append("project = %(project)s")
        params["project"] = project
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(f"SELECT * FROM alert_details {where} ORDER BY created_at DESC, alert_id DESC LIMIT %(limit)s", params)
        return cur.fetchall()


def acknowledge(conn: psycopg.Connection, alert_id: int) -> dict | None:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            """
            UPDATE alerts SET acknowledged_at = COALESCE(acknowledged_at, now())
             WHERE alert_id = %s
            RETURNING alert_id, acknowledged_at
            """,
            (alert_id,),
        )
        row = cur.fetchone()
    conn.commit()
    return row


def filter_options(conn: psycopg.Connection) -> dict:
    projects = [r[0] for r in conn.execute("SELECT project FROM projects ORDER BY project").fetchall()]
    packages = [r[0] for r in conn.execute("SELECT DISTINCT package FROM inventory ORDER BY package").fetchall()]
    return {"projects": projects, "packages": packages, "statuses": STATUSES}


def batches(conn: psycopg.Connection, limit: int = 50) -> list[dict]:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            """
            SELECT b.*, (SELECT count(*) FROM rejects r WHERE r.batch_id = b.batch_id) AS rejects
              FROM batches b ORDER BY b.started_at DESC LIMIT %s
            """,
            (limit,),
        )
        return cur.fetchall()


def rejects(conn: psycopg.Connection, batch_id: str | None = None, limit: int = 200) -> list[dict]:
    with conn.cursor(row_factory=dict_row) as cur:
        if batch_id:
            cur.execute("SELECT * FROM rejects WHERE batch_id = %s ORDER BY row_no LIMIT %s", (batch_id, limit))
        else:
            cur.execute("SELECT * FROM rejects ORDER BY batch_id DESC, row_no LIMIT %s", (limit,))
        return cur.fetchall()


def ingest_status(staging_dir: Path) -> dict:
    """Breaker and deferral figures from the ingestor's last run (read-only)."""
    last = read_json(Path(staging_dir) / "state" / "last_run.json", default=None)
    if not isinstance(last, dict):
        return {"available": False}
    sources = last.get("sources") or {}
    return {
        "available": True,
        "finished_at": last.get("finished_at"),
        "watchlist_from_cache": last.get("watchlist_from_cache", False),
        "pending_batches": last.get("pending_after", 0),
        "publish_ok": last.get("publish_ok", True),
        "sources": {
            name: {
                "breaker_open": bool(s.get("breaker_open")),
                "failed": s.get("failed", 0),
                "fetched_ok": s.get("fetched_ok", 0),
                "deferred": int(s.get("deferred_breaker", 0)) + int(s.get("over_budget", 0)),
            }
            for name, s in sources.items()
        },
        "lookups_deferred": sum(
            int(s.get("deferred_breaker", 0)) + int(s.get("over_budget", 0)) for s in sources.values()
        ),
        "any_breaker_open": any(bool(s.get("breaker_open")) for s in sources.values()),
    }
