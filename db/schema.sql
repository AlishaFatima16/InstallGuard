-- InstallGuard PostgreSQL schema (proposal section 6).
-- Loaded automatically by the postgres container on first start
-- (/docker-entrypoint-initdb.d) and by the test suite.

-- One row per staged batch. A worker claims it ('processing'), then
-- finishes it ('done') or, after the delivery limit, gives up ('failed').
CREATE TABLE IF NOT EXISTS batches (
    batch_id      text PRIMARY KEY,
    source        text NOT NULL CHECK (source IN ('pypi', 'osv', 'csv')),
    raw_path      text NOT NULL UNIQUE,
    sha256        text NOT NULL,
    fetched_at    timestamptz,
    status        text NOT NULL CHECK (status IN ('processing', 'done', 'failed')),
    attempts      integer NOT NULL DEFAULT 0,
    error         text,
    rows_in       integer,
    rows_written  integer,
    started_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz
);

-- CSV rows that failed validation, with the reason.
CREATE TABLE IF NOT EXISTS rejects (
    batch_id  text NOT NULL REFERENCES batches (batch_id) ON DELETE CASCADE,
    row_no    integer NOT NULL,
    reason    text NOT NULL,
    raw_row   text,
    PRIMARY KEY (batch_id, row_no)
);

CREATE TABLE IF NOT EXISTS projects (
    project               text PRIMARY KEY,
    inventory_fetched_at  timestamptz NOT NULL,
    batch_id              text REFERENCES batches (batch_id)
);

-- Pair state; rows referenced by an inventory form the ingestor's watchlist.
CREATE TABLE IF NOT EXISTS package_versions (
    package          text NOT NULL,
    version          text NOT NULL,
    pypi_status      text CHECK (pypi_status IN ('found', 'not_found')),
    yanked           boolean NOT NULL DEFAULT false,
    yanked_reason    text,
    pypi_fetched_at  timestamptz,
    pypi_batch_id    text REFERENCES batches (batch_id),
    osv_fetched_at   timestamptz,
    osv_batch_id     text REFERENCES batches (batch_id),
    last_error       text,
    last_error_at    timestamptz,
    added_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (package, version)
);

CREATE TABLE IF NOT EXISTS inventory (
    project  text NOT NULL REFERENCES projects (project) ON DELETE CASCADE,
    package  text NOT NULL,
    version  text NOT NULL,
    PRIMARY KEY (project, package, version),
    FOREIGN KEY (package, version) REFERENCES package_versions (package, version)
);

-- Each OSV record once, by id. group_key merges GHSA/PYSEC copies of one CVE.
CREATE TABLE IF NOT EXISTS advisories (
    advisory_id  text PRIMARY KEY,
    group_key    text NOT NULL,
    aliases      text[] NOT NULL DEFAULT '{}',
    summary      text,
    modified     timestamptz,
    batch_id     text REFERENCES batches (batch_id)
);
CREATE INDEX IF NOT EXISTS advisories_group_key_idx ON advisories (group_key);

CREATE TABLE IF NOT EXISTS affected (
    package      text NOT NULL,
    version      text NOT NULL,
    advisory_id  text NOT NULL REFERENCES advisories (advisory_id),
    batch_id     text REFERENCES batches (batch_id),
    PRIMARY KEY (package, version, advisory_id),
    FOREIGN KEY (package, version) REFERENCES package_versions (package, version)
);

-- An alert is created once per (project, pair, kind, group); the unique key
-- plus INSERT ... ON CONFLICT DO NOTHING RETURNING means it is sent once.
CREATE TABLE IF NOT EXISTS alerts (
    alert_id         bigserial PRIMARY KEY,
    project          text NOT NULL,
    package          text NOT NULL,
    version          text NOT NULL,
    kind             text NOT NULL CHECK (kind IN ('vulnerable', 'not_found', 'yanked')),
    group_key        text NOT NULL,   -- '-' when the alert is not an advisory
    batch_id         text REFERENCES batches (batch_id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    acknowledged_at  timestamptz,
    UNIQUE (project, package, version, kind, group_key)
);

-- Status of every pair, highest-risk first.
CREATE OR REPLACE VIEW pair_status AS
SELECT
    pv.package,
    pv.version,
    CASE
        WHEN EXISTS (SELECT 1 FROM affected a
                     WHERE a.package = pv.package AND a.version = pv.version) THEN 'vulnerable'
        WHEN pv.pypi_status = 'not_found' THEN 'not_found'
        WHEN pv.yanked THEN 'yanked'
        WHEN pv.osv_fetched_at IS NOT NULL THEN 'no_advisory'
        WHEN pv.last_error IS NOT NULL THEN 'failed'
        ELSE 'pending'
    END AS status,
    COALESCE((SELECT array_agg(DISTINCT adv.group_key ORDER BY adv.group_key)
              FROM affected a JOIN advisories adv USING (advisory_id)
              WHERE a.package = pv.package AND a.version = pv.version), '{}') AS group_keys,
    pv.pypi_status,
    pv.yanked,
    pv.yanked_reason,
    pv.pypi_fetched_at,
    pv.pypi_batch_id,
    pv.osv_fetched_at,
    pv.osv_batch_id,
    pv.last_error,
    pv.last_error_at
FROM package_versions pv;

-- Maps pair status to the projects that use the pair.
CREATE OR REPLACE VIEW project_findings AS
SELECT
    i.project,
    i.package,
    i.version,
    ps.status,
    ps.group_keys,
    ps.pypi_status,
    ps.yanked,
    ps.yanked_reason,
    ps.pypi_fetched_at,
    ps.pypi_batch_id,
    ps.osv_fetched_at,
    ps.osv_batch_id,
    ps.last_error,
    ps.last_error_at,
    p.inventory_fetched_at,
    p.batch_id AS inventory_batch_id
FROM inventory i
JOIN projects p USING (project)
JOIN pair_status ps USING (package, version);

-- Everything that should have an alert right now.
CREATE OR REPLACE VIEW alertable_findings AS
SELECT i.project, i.package, i.version, 'vulnerable'::text AS kind, adv.group_key
FROM inventory i
JOIN affected a USING (package, version)
JOIN advisories adv USING (advisory_id)
UNION
SELECT i.project, i.package, i.version, 'not_found', '-'
FROM inventory i JOIN package_versions pv USING (package, version)
WHERE pv.pypi_status = 'not_found'
UNION
SELECT i.project, i.package, i.version, 'yanked', '-'
FROM inventory i JOIN package_versions pv USING (package, version)
WHERE pv.yanked;

-- Alerts with the evidence that supports them.
CREATE OR REPLACE VIEW alert_details AS
SELECT
    al.alert_id,
    al.project,
    al.package,
    al.version,
    al.kind,
    al.group_key,
    al.batch_id,
    al.created_at,
    al.acknowledged_at,
    CASE al.kind WHEN 'vulnerable' THEN 'osv' ELSE 'pypi' END AS evidence_source,
    CASE al.kind WHEN 'vulnerable' THEN pv.osv_batch_id ELSE pv.pypi_batch_id END AS evidence_batch_id,
    CASE al.kind WHEN 'vulnerable' THEN pv.osv_fetched_at ELSE pv.pypi_fetched_at END AS evidence_fetched_at,
    (SELECT adv.summary FROM advisories adv
     WHERE adv.group_key = al.group_key AND adv.summary IS NOT NULL
     ORDER BY adv.advisory_id LIMIT 1) AS summary,
    COALESCE((SELECT array_agg(adv.advisory_id ORDER BY adv.advisory_id)
              FROM advisories adv WHERE adv.group_key = al.group_key), '{}') AS advisory_ids,
    pv.yanked_reason
FROM alerts al
LEFT JOIN package_versions pv USING (package, version);
