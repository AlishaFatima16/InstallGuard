# InstallGuard: Live Dependency Risk Intelligence for AI-Assisted Development

Programming for AI · Bonus Project · UET Lahore
Alisha Fatima (2025-AI-253) · Muhammad Subhan (2025-AI-290) · Section A(E) Afternoon

InstallGuard collects dependency inventories (CSV) and evidence from the **PyPI JSON API** and the **OSV API** on a
schedule. It keeps every raw response, processes batches with parallel workers, and pushes evidence-backed alerts to
a live dashboard. The dashboard shows which projects use an affected version, what evidence supports it, and when it
was checked.

**Scope:** PyPI only, exact `==` versions, up to 100 package-version pairs. Only metadata is read: nothing is
installed or run.
A missing package is not proof of malware, and getting no advisory back is not proof of safety. InstallGuard maps
published advisories to projects. It does not find new vulnerabilities.

---

## 1. Quick start

Requirements: Docker Desktop (with Compose v2) and internet access to `pypi.org` and `api.osv.dev`.

```powershell
docker compose up --build
```

| What | URL |
|---|---|
| Live dashboard (installguard-ui) | http://localhost:8080 |
| Dashboard snapshot (GitHub Pages, saved data, not live) | https://alishafatima16.github.io/InstallGuard/ |
| API docs (FastAPI) | http://localhost:8000/docs |
| Grafana (anonymous viewer; admin / admin) | http://localhost:3000 |
| Prometheus (targets, alerts) | http://localhost:9090 |
| RabbitMQ management (installguard / installguard) | http://localhost:15672 |

The ingestor runs once at startup and then every 5 minutes.

- **First run:** it stages the CSV files in `./inbox`. Workers load them into PostgreSQL, which fills the watchlist.
- **Next run:** it fetches PyPI and OSV evidence for the watched pairs.

For a faster demo, set the cycle to 60 seconds:

```powershell
$env:INGEST_INTERVAL_SECONDS=60; docker compose up --build
```

All ports are bound to `127.0.0.1`, so nothing is exposed to the network. To change the default passwords, copy
`.env.example` to `.env` and edit it **before the first start**.

To add a project, drop a CSV file into `./inbox`:

```csv
project,ecosystem,package,version
demo-portal,PyPI,requests,2.19.1
```

It is picked up on the next run, or at once with:

```powershell
docker compose exec ingestor python -m installguard.ingestor
```

After staging a new inventory the run waits 5 s (`INVENTORY_WAIT`), so its pairs are looked up in the same run.

The demo inbox contains six projects. Together they produce every status:

| Status | Example |
|---|---|
| vulnerable | `requests==2.19.1` (CVE-2018-18074, and more) |
| not found | `flask-securex==1.0`, `installguard-no-such-package-demo==1.0` (PyPI 404) |
| yanked | `attrs==21.1.0` |
| no advisory | `numpy==2.1.0` |
| CSV reject | `left-pad` (npm), `pandas>=2.0` and `django>=2.0` (not exact versions) |

---

## 2. Architecture

```
 PyPI JSON API ─┐                                                     ┌─► redis ──► api (FastAPI) ──WS──► installguard-ui
 OSV API ───────┼─► ingestor ──► staging ──► rabbitmq ──► worker ×4 ──┤   pub/sub    REST + /ws          (nginx, browser)
 ./inbox CSV ───┘   cron */5     raw/*.jsonl  batches.raw  prefetch 1 └─► postgres ◄── watchlist read (cached if down)
                    ≤40/API/run  pending/     batches.dead ack after
                    breaker      state/       (DLQ)        COMMIT
                        │                                      │
                        └──► pushgateway ──► prometheus ◄──────┘  /metrics ──► grafana
```

| Step | Where | What happens |
|---|---|---|
| 1 | `installguard/ingestor/scheduler.py`, `run.py` | Every 5 min, a run takes a file lock (no overlap). It republishes leftover `pending/` markers (oldest first, max 50), stages new or changed inbox CSVs, reads the watchlist from PostgreSQL (or its cached copy), and picks the **due** lookups: new pairs, OSV older than 6 h, PyPI older than 24 h, and failed lookups past their backoff. At most 40 per API per run. |
| 2 | `installguard/staging.py` | Each batch (≤10 lookups of one source, or one CSV file) is written atomically (temp + rename) as JSON Lines with the request, status, fetch time and the body **exactly as received**. A SHA-256 and a `pending/` marker are written with it. |
| 3 | `installguard/rabbit.py` | A persistent message `{batch_id, source, path, sha256}` goes to `batches.raw`. The marker is removed after the publisher confirm. The ingestor pushes its metrics and exits. |
| 4–5 | `installguard/worker/` | A worker (prefetch 1) skips batches already `done`. It reads the raw file by path, checks the SHA-256, and transforms the batch. Evidence, alerts and batch status are written in **one transaction**, and the message is acked only after COMMIT. |
| 6–7 | `installguard/api/main.py`, `ui/app.js` | New alerts go to Redis `installguard.events` after COMMIT. The API pushes them to every open WebSocket. On each (re)connect, the browser reloads the REST snapshot, which recovers anything pub/sub missed. |

### Containers (all in `docker-compose.yml`)

`postgres`, `rabbitmq`, `redis`, `ingestor`, `worker` (4 replicas), `api`, `installguard-ui`, `pushgateway`,
`prometheus`, `grafana`. There is one network. Named volumes: `staging`, `rabbitmq`, `postgres`.

### RabbitMQ

- `batches.raw`: quorum queue, `x-max-length 500`, `x-overflow reject-publish`, `x-delivery-limit 2`. Dead-letters
  into `batches.dead`.
- `batches.dead`: quorum queue that holds poison batches.
- The container has a fixed hostname, because RabbitMQ stores its queues under the node name.

---

## 3. Transformations (workers only, `installguard/worker/transform.py`)

- **Validate and normalise.**
  - CSV header and fields are checked.
  - The ecosystem must be PyPI.
  - The version must be one exact PEP 440 version: `2.19.1` or `==2.19.1` pass, `>=2.0` is rejected.
  - Names are normalised to PEP 503 (`scikit_learn` becomes `scikit-learn`). All times are UTC.
  - Duplicate rows are dropped. Bad rows go to `rejects` with a reason.
  - An unreadable file, or a response with the wrong JSON shape, fails the whole batch.
- **Merge advisory aliases.** Each OSV record is stored once, by `id`. Its `group_key` is its CVE alias if it has
  one, otherwise the smallest of its ID and aliases. GHSA and PYSEC copies of one CVE therefore count, and alert,
  once.
- **Status per pair:** `vulnerable`, `not_found` (404), `yanked`, `no_advisory`, or `pending`/`failed`.
  The view `project_findings` maps each pair status to the projects that use the pair.
- **Newer wins.** Pair state and project inventories are replaced only by a newer source fetch time. A failed lookup
  only records `last_error` and never erases earlier evidence.
- **No duplicates.** Batches that are already `done` are skipped. Writes are upserts. Alerts use
  `INSERT … ON CONFLICT DO NOTHING RETURNING`, so processing order does not matter and no alert is sent twice.
- **No missed alerts.** A PostgreSQL advisory lock serialises batch commits. Without it, one worker storing an
  inventory and another storing its evidence at the same moment could not see each other's rows, and both would miss
  the alert.

### PostgreSQL tables (`db/schema.sql`)

`batches`, `rejects`, `projects`, `inventory`, `package_versions` (also serves as the watchlist), `advisories`,
`affected`, `alerts`.
Views: `pair_status`, `project_findings`, `alertable_findings`, `alert_details`.

---

## 4. Failure handling and safe recovery

Every retry is **bounded**, **jittered** and **concurrency-limited**. Outages never use up a batch's poison attempts.

| Failure | What happens | Safe recovery |
|---|---|---|
| PyPI/OSV down, slow, 429 | 10 s timeout. At most 2 retries with backoff + jitter, honouring `Retry-After`. 3 failures in a row open that source's breaker for the rest of the run. | Old evidence is kept. A failed lookup retries after 15 min, doubling up to 6 h (±10 % jitter). The 40-per-run budget spreads out the backlog. |
| Ingestor crash; RabbitMQ down or full | The lock blocks overlapping runs, and writes are atomic. If publishing fails or the queue is full, the file and its marker stay. | The next run republishes them, oldest first, max 50. New batches wait behind them (backpressure). |
| Worker crash before COMMIT | The transaction rolls back. The unacked message is redelivered to another worker. | `restart: unless-stopped` restarts the worker. |
| Poison batch | The worker nacks it, and the delivery count rises. | The 3rd failed delivery is rejected to `batches.dead`. The batch is marked `failed` and the raw file is kept. |
| PostgreSQL down | The worker holds its one message unacked (no attempt is used). It retries with backoff 1 → 30 s and keeps heartbeats alive via `connection.sleep()`. The ingestor keeps staging and queuing, using its cached watchlist. | Each worker resumes with one batch. |
| Redis or API down | Workers still commit. A missed push is counted (`events_publish_failed_total`), not retried. | The API and browsers reconnect with jittered backoff and reload the snapshot. |

---

## 5. Viva tests

Run the commands from the project folder while the stack is up. The tools live in `installguard/tools/` and run
inside the ingestor container.

### Safe recovery: circuit breaker

```powershell
$env:OSV_URL="http://10.255.255.1/v1/query"; docker compose up -d ingestor
```

Wait two runs. The dashboard shows *breaker open: OSV*, and Grafana shows **Breaker open / pending batches**. Old
evidence stays on screen. Then restore OSV:

```powershell
Remove-Item Env:OSV_URL; docker compose up -d ingestor
```

Evidence: the ingestor logs show at most 40 OSV lookups per run, so there is no spike.

### Fault tolerance: kill a worker mid-batch

```powershell
$env:WORKER_DEMO_DELAY=8; docker compose up -d worker
```

While a batch is being processed (Grafana **Workers up / busy**), kill one worker:

```powershell
docker kill (docker compose ps -q worker | Select-Object -First 1)
```

Evidence: the batch is redelivered and completed once, and there are no partial rows (`counts` below).

Docker treats `docker kill` as a manual stop, so `restart: unless-stopped` leaves that container down; bring it back
with `docker compose up -d worker`. To show the restart policy, crash the worker process from inside the container
instead (workers run under `init: true`, so the worker is PID 1's child):

```powershell
docker compose exec worker sh -c 'kill -9 $(cat /proc/1/task/1/children)'
```

`docker compose ps worker` then shows the container back up, and its restart count goes up by one.

### Observability: poison batch to DLQ

```powershell
docker compose exec ingestor python -m installguard.tools.poison
```

Evidence: after 3 deliveries the batch is in `batches.dead`, `/api/batches` shows it as `failed`, and the
**DeadLetterGrowing** alert fires (Prometheus → Alerts). To corrupt a real staged batch instead, add
`--corrupt <batch_id>`.

### Decoupling: stop PostgreSQL for 3 minutes

```powershell
docker compose stop postgres
```

Evidence: `worker_db_up` = 0, the queue grows when new batches arrive, and nothing is dead-lettered. Then:

```powershell
docker compose start postgres
```

The queue then drains steadily.

### Scaling: 1 worker, then 4

```powershell
docker compose up -d --scale worker=1
```

```powershell
docker compose exec ingestor python -m installguard.tools.replay --count 50 --reset-db --yes
```

Note the drain time in Grafana (**Queue depth**). Then switch to 4 workers and repeat:

```powershell
docker compose up -d --scale worker=4
```

```powershell
docker compose exec ingestor python -m installguard.tools.replay --count 50 --reset-db --yes
```

Evidence: the drain is shorter (no fixed speed-up is promised) and the final counts are identical. Check them with:

```powershell
docker compose exec ingestor python -m installguard.tools.counts
```

If the ingestor has not staged 50 batches yet, use the number that exists, or let it run a few cycles first.
`replay` skips batches already marked `failed` (poison batches), so they don't go to the DLQ again. Add
`--include-failed` to replay them too. `--reset-db` **empties every InstallGuard table**.
`WORKER_DEMO_DELAY` makes the difference easier to see.

### Idempotency: replay again without resetting

```powershell
docker compose exec ingestor python -m installguard.tools.replay --count 50
```

Evidence: row and alert counts are unchanged, every delivery is logged as `already done; skipping`, and no new
WebSocket alerts appear.

### Backlog alert

While workers are scaled to 0, more than 20 queued batches fire **QueueBacklog**.

---

## 6. Monitoring

- **Worker metrics** (`:9100/metrics` on each replica): `batches_processed_total`, `batches_failed_total`,
  `batch_processing_seconds`, `rows_written_total`, `worker_busy`, `worker_db_up`, `alerts_created_total`,
  `events_publish_failed_total`.
- **Ingestor:** pushes `installguard_ingest_*` metrics to the Pushgateway after every run. These cover the last
  success time, lookups per source, deferred lookups, breaker state and pending markers.
- **Prometheus** scrapes every 15 s: workers (found through Docker DNS, so scaling needs no config change),
  RabbitMQ per-queue metrics, the Pushgateway and the API.
- **Alerts** (`monitoring/alert_rules.yml`): **WorkerDown** (fewer than 4 workers up, so it also fires
  during the 1-worker scaling test), **QueueBacklog** (>20), **DeadLetterGrowing**,
  **IngestStale** (no completed run for 15 min).
- **Grafana** is provisioned at startup. The *InstallGuard · pipeline health* dashboard shows workers up, queue
  depth, batches/min, p95 batch time, dead letters, last ingest, failed deliveries, ingestor lookups, breaker state
  and firing alerts.

---

## 7. API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/snapshot?project=&package=&status=&history=` | Summary cards, findings, alerts, filter options, source freshness, breaker state |
| GET | `/api/alerts?include_acknowledged=` | Alert list or history |
| POST | `/api/alerts/{id}/ack` | Acknowledge an alert (it stays in history) |
| GET | `/api/batches`, `/api/rejects?batch_id=` | Batch status, rejected CSV rows |
| GET | `/api/health`, `/metrics` | Health, Prometheus metrics |
| WS | `/ws` | Pushes `alert`, `batch`, `status` and `resync` events |

---

## 8. Tests (no Docker needed)

```powershell
pip install -r requirements-dev.txt
```

```powershell
python -m pytest -q
```

The suite has 69 tests:

- **Transformations:** validation, normalisation, alias merging, paging, corrupt files.
- **Ingestor:** due selection, backoff, the 40-lookup budget, breaker, `Retry-After`, a full queue, RabbitMQ down,
  watchlist cache, run lock.
- **Database:** concurrent commits, newer wins, idempotent replay, order independence, the 100-pair cap, rejects. These run against an
  embedded PostgreSQL 16 (`pgserver`).
- **Worker:** ack after commit, poison to the DLQ on the 3rd delivery, holding a message through a PostgreSQL
  outage, Redis down.
- **API:** snapshot figures, filters, acknowledge, WebSocket hello.

---

## 9. Project layout

```
docker-compose.yml   Dockerfile   requirements*.txt   .env.example
db/schema.sql                      PostgreSQL tables and views
installguard/
  config.py names.py staging.py rabbit.py events.py timeutil.py
  ingestor/   scheduler.py (cron) run.py clients.py state.py lock.py metrics.py
  worker/     consumer.py transform.py store.py metrics.py
  api/        main.py queries.py
  tools/      replay.py poison.py counts.py reset_db.py
ui/                                 index.html app.js styles.css nginx.conf
monitoring/                         prometheus.yml alert_rules.yml grafana/
rabbitmq/                           enabled_plugins rabbitmq.conf
inbox/                              demo project inventories (CSV)
tests/                              pytest suite (settings in pyproject.toml)
```

## 10. Differences from the proposal

- The 5-minute schedule is run by a small Python scheduler (`ingestor/scheduler.py`) instead of the `cron` daemon.
  It starts one separate ingestor process per tick, aligned to the clock, and keeps the container's environment.
- `docker kill` counts as a manual stop, so Docker does not restart that container (see the fault-tolerance test).

## 11. Data sources

- PyPI JSON API: https://docs.pypi.org/api/json/
- OSV API: https://google.github.io/osv.dev/post-v1-query/
- RabbitMQ quorum queues: https://www.rabbitmq.com/docs/quorum-queues
