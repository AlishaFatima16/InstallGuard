"""PostgreSQL writes for one batch, all in one transaction (proposal sections 5-6).

* Batches already 'done' are skipped.
* Newer wins: pair state and project inventories are replaced only by a newer
  source fetch time, so out-of-order or replayed batches cannot overwrite them.
* A failed lookup only records last_error; it never erases earlier evidence.
* Alerts use INSERT ... ON CONFLICT DO NOTHING RETURNING, so each alert is
  created (and later sent) exactly once whatever the processing order.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import psycopg
from psycopg.rows import dict_row

from .transform import BatchResult, Reject

# Serialises batch commits. Without it, two workers committing an inventory and its
# evidence at the same moment cannot see each other's rows, and both miss the alert.
# It also makes the 100-pair cap exact.
BATCH_LOCK_ID = 7_411_001


@dataclass
class ApplyOutcome:
    skipped: bool = False
    rows_written: int = 0
    new_alerts: list[dict] = field(default_factory=list)
    stale: int = 0  # observations ignored because newer evidence was already stored
    rejects: int = 0


def is_done(conn: psycopg.Connection, batch_id: str) -> bool:
    row = conn.execute("SELECT status FROM batches WHERE batch_id = %s", (batch_id,)).fetchone()
    conn.commit()
    return bool(row and row[0] == "done")


def apply_batch(
    conn: psycopg.Connection, message: dict, result: BatchResult, attempts: int, max_pairs: int = 100
) -> ApplyOutcome:
    out = ApplyOutcome()
    with conn.transaction():
        cur = conn.cursor()
        cur.execute("SELECT pg_advisory_xact_lock(%s)", (BATCH_LOCK_ID,))
        cur.execute(
            """
            INSERT INTO batches (batch_id, source, raw_path, sha256, fetched_at, status, attempts, started_at)
            VALUES (%(batch_id)s, %(source)s, %(path)s, %(sha256)s, %(fetched_at)s, 'processing', %(attempts)s, now())
            ON CONFLICT (batch_id) DO UPDATE
               SET status = 'processing', attempts = EXCLUDED.attempts, error = NULL, started_at = now()
             WHERE batches.status <> 'done'
            RETURNING batch_id
            """,
            {**message, "fetched_at": result.fetched_at, "attempts": attempts},
        )
        if cur.fetchone() is None:  # another worker finished it meanwhile
            out.skipped = True
            return out

        batch_id = message["batch_id"]
        if result.source == "csv":
            projects = _apply_csv(cur, batch_id, result, max_pairs, out)
            new = _derive_alerts(cur, batch_id, projects=projects)
        elif result.source == "pypi":
            pairs = _apply_pypi(cur, batch_id, result, out)
            new = _derive_alerts(cur, batch_id, pairs=pairs)
        else:
            pairs = _apply_osv(cur, batch_id, result, out)
            new = _derive_alerts(cur, batch_id, pairs=pairs)

        out.new_alerts = _alert_details(conn, [a["alert_id"] for a in new])
        out.rows_written += len(new)
        cur.execute(
            """
            UPDATE batches
               SET status = 'done', finished_at = now(), error = NULL,
                   rows_in = %s, rows_written = %s
             WHERE batch_id = %s
            """,
            (result.rows_in, out.rows_written, batch_id),
        )
    return out


def record_failure(conn: psycopg.Connection, message: dict, attempts: int, error: str, final: bool) -> None:
    """Note a failed attempt; after the last allowed delivery the batch is 'failed'."""
    with conn.transaction():
        conn.execute(
            """
            INSERT INTO batches (batch_id, source, raw_path, sha256, status, attempts, error, finished_at)
            VALUES (%(batch_id)s, %(source)s, %(path)s, %(sha256)s, %(status)s, %(attempts)s, %(error)s,
                    CASE WHEN %(final)s THEN now() END)
            ON CONFLICT (batch_id) DO UPDATE
               SET status = EXCLUDED.status, attempts = EXCLUDED.attempts,
                   error = EXCLUDED.error, finished_at = EXCLUDED.finished_at
             WHERE batches.status <> 'done'
            """,
            {
                "batch_id": message["batch_id"],
                "source": message["source"] if message.get("source") in ("csv", "pypi", "osv") else "csv",
                "path": message.get("path") or f"unknown/{message['batch_id']}",
                "sha256": message.get("sha256") or "",
                "status": "failed" if final else "processing",
                "attempts": attempts,
                "error": error[:1000],
                "final": final,
            },
        )


# ------------------------------------------------------------------------ CSV
def _apply_csv(cur, batch_id: str, result: BatchResult, max_pairs: int, out: ApplyOutcome) -> list[str]:
    csv = result.csv
    rejects: list[Reject] = list(csv.rejects)
    touched: list[str] = []

    for project, rows in csv.projects.items():
        cur.execute(
            """
            INSERT INTO projects (project, inventory_fetched_at, batch_id) VALUES (%s, %s, %s)
            ON CONFLICT (project) DO UPDATE
               SET inventory_fetched_at = EXCLUDED.inventory_fetched_at, batch_id = EXCLUDED.batch_id
             WHERE projects.inventory_fetched_at < EXCLUDED.inventory_fetched_at
            RETURNING project
            """,
            (project, csv.fetched_at, batch_id),
        )
        if cur.fetchone() is None:
            out.stale += 1  # a newer inventory for this project is already stored
            continue

        # Enforce the 100-pair scope: new pairs beyond the cap are rejected.
        cur.execute("SELECT DISTINCT package, version FROM inventory WHERE project <> %s", (project,))
        other_pairs = {(r[0], r[1]) for r in cur.fetchall()}
        room = max_pairs - len(other_pairs)
        accepted = []
        for row in rows:
            pair = (row.package, row.version)
            if pair in other_pairs:
                accepted.append(row)
            elif room > 0:
                accepted.append(row)
                other_pairs.add(pair)
                room -= 1
            else:
                rejects.append(
                    Reject(row.row_no, f"watchlist limit of {max_pairs} package-version pairs reached",
                           f"{project},PyPI,{row.package},{row.version}")
                )

        cur.executemany(
            "INSERT INTO package_versions (package, version) VALUES (%s, %s) ON CONFLICT DO NOTHING",
            [(r.package, r.version) for r in accepted],
        )
        cur.execute("DELETE FROM inventory WHERE project = %s", (project,))
        cur.executemany(
            "INSERT INTO inventory (project, package, version) VALUES (%s, %s, %s)",
            [(project, r.package, r.version) for r in accepted],
        )
        out.rows_written += 1 + len(accepted)
        touched.append(project)

    if rejects:
        cur.executemany(
            """
            INSERT INTO rejects (batch_id, row_no, reason, raw_row) VALUES (%s, %s, %s, %s)
            ON CONFLICT (batch_id, row_no) DO UPDATE SET reason = EXCLUDED.reason, raw_row = EXCLUDED.raw_row
            """,
            [(batch_id, r.row_no, r.reason, r.raw_row[:1000]) for r in rejects],
        )
    out.rejects = len(rejects)
    return touched


# ----------------------------------------------------------------------- PyPI
def _ensure_pairs(cur, pairs) -> None:
    cur.executemany(
        "INSERT INTO package_versions (package, version) VALUES (%s, %s) ON CONFLICT DO NOTHING",
        list(pairs),
    )


def _record_error(cur, package, version, error, at) -> None:
    cur.execute(
        """
        UPDATE package_versions SET last_error = %s, last_error_at = %s
         WHERE package = %s AND version = %s AND (last_error_at IS NULL OR last_error_at < %s)
        """,
        (error, at, package, version, at),
    )


def _apply_pypi(cur, batch_id: str, result: BatchResult, out: ApplyOutcome) -> list[tuple[str, str]]:
    _ensure_pairs(cur, {(o.package, o.version) for o in result.pypi})
    for o in result.pypi:
        if not o.ok:
            _record_error(cur, o.package, o.version, o.error, o.fetched_at)
            continue
        cur.execute(
            """
            UPDATE package_versions
               SET pypi_status = %(status)s, yanked = %(yanked)s, yanked_reason = %(reason)s,
                   pypi_fetched_at = %(at)s, pypi_batch_id = %(batch)s,
                   last_error = CASE WHEN last_error_at IS NULL OR last_error_at <= %(at)s
                                     THEN NULL ELSE last_error END,
                   last_error_at = CASE WHEN last_error_at IS NULL OR last_error_at <= %(at)s
                                        THEN NULL ELSE last_error_at END
             WHERE package = %(package)s AND version = %(version)s
               AND (pypi_fetched_at IS NULL OR pypi_fetched_at < %(at)s)
            """,
            {
                "status": o.pypi_status,
                "yanked": o.yanked,
                "reason": o.yanked_reason,
                "at": o.fetched_at,
                "batch": batch_id,
                "package": o.package,
                "version": o.version,
            },
        )
        if cur.rowcount:
            out.rows_written += 1
        else:
            out.stale += 1
    return sorted({(o.package, o.version) for o in result.pypi})


# ------------------------------------------------------------------------ OSV
def _apply_osv(cur, batch_id: str, result: BatchResult, out: ApplyOutcome) -> list[tuple[str, str]]:
    _ensure_pairs(cur, {(o.package, o.version) for o in result.osv})
    for adv in result.advisories.values():
        cur.execute(
            """
            INSERT INTO advisories (advisory_id, group_key, aliases, summary, modified, batch_id)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (advisory_id) DO UPDATE
               SET group_key = EXCLUDED.group_key, aliases = EXCLUDED.aliases,
                   summary = EXCLUDED.summary, modified = EXCLUDED.modified, batch_id = EXCLUDED.batch_id
             WHERE advisories.modified IS NULL
                OR (EXCLUDED.modified IS NOT NULL AND EXCLUDED.modified > advisories.modified)
            """,
            (adv.advisory_id, adv.group_key, adv.aliases, adv.summary, adv.modified, batch_id),
        )
        out.rows_written += cur.rowcount
    for o in result.osv:
        if not o.ok:
            _record_error(cur, o.package, o.version, o.error, o.fetched_at)
            continue
        cur.execute(
            """
            UPDATE package_versions
               SET osv_fetched_at = %(at)s, osv_batch_id = %(batch)s,
                   last_error = CASE WHEN last_error_at IS NULL OR last_error_at <= %(at)s
                                     THEN NULL ELSE last_error END,
                   last_error_at = CASE WHEN last_error_at IS NULL OR last_error_at <= %(at)s
                                        THEN NULL ELSE last_error_at END
             WHERE package = %(package)s AND version = %(version)s
               AND (osv_fetched_at IS NULL OR osv_fetched_at < %(at)s)
            RETURNING 1
            """,
            {"at": o.fetched_at, "batch": batch_id, "package": o.package, "version": o.version},
        )
        if cur.fetchone() is None:
            out.stale += 1
            continue
        # This batch holds the newest OSV answer: it replaces the affected set.
        cur.execute("DELETE FROM affected WHERE package = %s AND version = %s", (o.package, o.version))
        cur.executemany(
            "INSERT INTO affected (package, version, advisory_id, batch_id) VALUES (%s, %s, %s, %s)",
            [(o.package, o.version, adv_id, batch_id) for adv_id in o.advisory_ids],
        )
        out.rows_written += 1 + len(o.advisory_ids)
    return sorted({(o.package, o.version) for o in result.osv})


# --------------------------------------------------------------------- alerts
def _derive_alerts(cur, batch_id: str, projects: list[str] | None = None, pairs=None) -> list[dict]:
    if projects is not None:
        if not projects:
            return []
        where, params = "project = ANY(%(projects)s)", {"projects": projects}
    else:
        if not pairs:
            return []
        where = "(package, version) IN (SELECT * FROM unnest(%(pkgs)s::text[], %(vers)s::text[]))"
        params = {"pkgs": [p for p, _ in pairs], "vers": [v for _, v in pairs]}
    cur.execute(
        f"""
        INSERT INTO alerts (project, package, version, kind, group_key, batch_id)
        SELECT project, package, version, kind, group_key, %(batch_id)s
          FROM alertable_findings
         WHERE {where}
        ON CONFLICT (project, package, version, kind, group_key) DO NOTHING
        RETURNING alert_id
        """,
        {**params, "batch_id": batch_id},
    )
    return [{"alert_id": r[0]} for r in cur.fetchall()]


def _alert_details(conn: psycopg.Connection, alert_ids: list[int]) -> list[dict]:
    if not alert_ids:
        return []
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT * FROM alert_details WHERE alert_id = ANY(%s) ORDER BY alert_id", (alert_ids,))
        return cur.fetchall()
