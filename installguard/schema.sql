CREATE TABLE IF NOT EXISTS batches (
  batch_id text PRIMARY KEY, source text NOT NULL, raw_path text UNIQUE NOT NULL, sha256 text NOT NULL,
  fetched_at timestamptz, status text NOT NULL, attempts int NOT NULL DEFAULT 0, error text);
CREATE TABLE IF NOT EXISTS rejects (
  batch_id text REFERENCES batches, row_no int, reason text NOT NULL, PRIMARY KEY (batch_id, row_no));
CREATE TABLE IF NOT EXISTS projects (project text PRIMARY KEY, inventory_fetched_at timestamptz NOT NULL, batch_id text);
CREATE TABLE IF NOT EXISTS inventory (
  project text REFERENCES projects, package text, version text, PRIMARY KEY (project, package, version));
CREATE TABLE IF NOT EXISTS package_versions (
  package text, version text, pypi_status int, yanked boolean, yanked_reason text,
  pypi_fetched_at timestamptz, osv_fetched_at timestamptz, last_error text, PRIMARY KEY (package, version));
CREATE TABLE IF NOT EXISTS advisories (
  advisory_id text PRIMARY KEY, group_key text NOT NULL, aliases text[] NOT NULL, summary text, modified timestamptz);
CREATE TABLE IF NOT EXISTS affected (
  package text, version text, advisory_id text REFERENCES advisories, batch_id text,
  PRIMARY KEY (package, version, advisory_id));
CREATE TABLE IF NOT EXISTS alerts (
  alert_id bigserial PRIMARY KEY, project text NOT NULL, package text NOT NULL, version text NOT NULL,
  kind text NOT NULL, group_key text NOT NULL DEFAULT '-', batch_id text,
  created_at timestamptz NOT NULL DEFAULT now(), acknowledged_at timestamptz,
  UNIQUE (project, package, version, kind, group_key));

CREATE OR REPLACE VIEW project_findings AS
SELECT i.project, i.package, i.version,
  CASE WHEN p.pypi_status = 404 THEN 'not_found'
       WHEN a.groups IS NOT NULL THEN 'vulnerable'
       WHEN p.yanked THEN 'yanked'
       WHEN p.osv_fetched_at IS NOT NULL AND p.pypi_fetched_at IS NOT NULL THEN 'no_advisory'
       WHEN p.last_error IS NOT NULL THEN 'failed'
       ELSE 'pending' END AS status,
  a.groups, p.yanked_reason, p.pypi_fetched_at, p.osv_fetched_at, p.last_error
FROM inventory i
LEFT JOIN package_versions p USING (package, version)
LEFT JOIN LATERAL (
  SELECT array_agg(DISTINCT d.group_key ORDER BY d.group_key) AS groups
  FROM affected f JOIN advisories d USING (advisory_id)
  WHERE f.package = i.package AND f.version = i.version) a ON true;
