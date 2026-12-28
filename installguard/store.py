"""Write one batch in one transaction. Safe to replay: upserts, and newer data wins."""

CHANNEL = "installguard.events"
ALERT_LOCK = 7421  # serialises alert derivation so two workers cannot both miss one


def write_batch(db, message, source, lines):
    """Returns (rows_written, new_alerts). `lines` are already transformed."""
    batch_id, rows = message["batch_id"], 0
    with db.transaction():
        db.execute("SELECT pg_advisory_xact_lock(%s)", (ALERT_LOCK,))
        if source == "csv":
            rows = _inventory(db, batch_id, lines)
        else:
            for item in lines:
                rows += _lookup(db, batch_id, source, item)
        alerts = _alerts(db, batch_id)
        db.execute("UPDATE batches SET status='done', error=NULL WHERE batch_id=%s", (batch_id,))
    return rows, alerts


def start_batch(db, message):
    """Record the attempt. False if this batch is already done."""
    with db.transaction():
        row = db.execute(
            """INSERT INTO batches (batch_id, source, raw_path, sha256, status, attempts)
               VALUES (%s,%s,%s,%s,'processing',1)
               ON CONFLICT (batch_id) DO UPDATE SET attempts = batches.attempts + 1
               RETURNING status""",
            (message["batch_id"], message["source"], message["path"], message["sha256"])).fetchone()
    return row[0] != "done"


def fail_batch(db, message, error):
    with db.transaction():
        db.execute("UPDATE batches SET status='failed', error=%s WHERE batch_id=%s AND status<>'done'",
                   (error[:500], message["batch_id"]))


def _inventory(db, batch_id, parsed):
    rows, rejects, fetched_at = parsed
    for number, reason in rejects:
        db.execute("INSERT INTO rejects VALUES (%s,%s,%s) ON CONFLICT DO NOTHING", (batch_id, number, reason))
    written = 0
    for project in sorted({r[0] for r in rows}):
        newer = db.execute(
            """INSERT INTO projects VALUES (%s,%s,%s)
               ON CONFLICT (project) DO UPDATE SET inventory_fetched_at=excluded.inventory_fetched_at,
                 batch_id=excluded.batch_id
               WHERE projects.inventory_fetched_at < excluded.inventory_fetched_at
               RETURNING project""", (project, fetched_at, batch_id)).fetchone()
        if not newer:
            continue
        db.execute("DELETE FROM inventory WHERE project=%s", (project,))
        for _, package, version in (r for r in rows if r[0] == project):
            db.execute("INSERT INTO inventory VALUES (%s,%s,%s)", (project, package, version))
            db.execute("INSERT INTO package_versions (package, version) VALUES (%s,%s) ON CONFLICT DO NOTHING",
                       (package, version))
            written += 1
    return written


def _lookup(db, batch_id, source, item):
    key = (item["package"], item["version"])
    column = {"pypi": "pypi_fetched_at", "osv": "osv_fetched_at"}[source]
    db.execute("INSERT INTO package_versions (package, version) VALUES (%s,%s) ON CONFLICT DO NOTHING", key)
    if item["error"]:  # a failed lookup never erases earlier evidence
        db.execute("UPDATE package_versions SET last_error=%s WHERE package=%s AND version=%s",
                   (f"{source}: {item['error']}", *key))
        return 0
    newer = db.execute(
        f"""UPDATE package_versions SET {column}=%s, last_error=NULL
            WHERE package=%s AND version=%s AND ({column} IS NULL OR {column} < %s) RETURNING 1""",
        (item["fetched_at"], *key, item["fetched_at"])).fetchone()
    if not newer:
        return 0
    if source == "pypi":
        db.execute("UPDATE package_versions SET pypi_status=%s, yanked=%s, yanked_reason=%s "
                   "WHERE package=%s AND version=%s", (item["status"], item["yanked"], item["reason"], *key))
        return 1
    db.execute("DELETE FROM affected WHERE package=%s AND version=%s", key)
    for a in item["advisories"]:
        db.execute(
            """INSERT INTO advisories VALUES (%s,%s,%s,%s,%s)
               ON CONFLICT (advisory_id) DO UPDATE SET group_key=excluded.group_key, aliases=excluded.aliases,
                 summary=excluded.summary, modified=excluded.modified""",
            (a["id"], a["group_key"], a["aliases"], a["summary"], a["modified"]))
        db.execute("INSERT INTO affected VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING", (*key, a["id"], batch_id))
    return 1 + len(item["advisories"])


def _alerts(db, batch_id):
    """Each problem alerts once per project, whatever order the batches arrive in."""
    return db.execute(
        """INSERT INTO alerts (project, package, version, kind, group_key, batch_id)
           SELECT i.project, i.package, i.version, 'vulnerable', d.group_key, %(b)s
             FROM inventory i JOIN affected f USING (package, version) JOIN advisories d USING (advisory_id)
             GROUP BY 1, 2, 3, 5
           UNION ALL
           SELECT i.project, i.package, i.version, 'not_found', '-', %(b)s
             FROM inventory i JOIN package_versions p USING (package, version) WHERE p.pypi_status = 404
           UNION ALL
           SELECT i.project, i.package, i.version, 'yanked', '-', %(b)s
             FROM inventory i JOIN package_versions p USING (package, version) WHERE p.yanked
           ON CONFLICT DO NOTHING
           RETURNING project, package, version, kind, group_key""", {"b": batch_id}).fetchall()
