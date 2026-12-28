# InstallGuard: live dependency risk intelligence

Which of your projects use a PyPI release with a published advisory, a yanked release, or a package that
does not exist? InstallGuard reads dependency inventories, checks PyPI and OSV on a schedule, processes
the raw responses with four parallel workers and pushes each new problem to a live dashboard once.

A missing package is not proof of malware, and no advisory is not proof of safety. It maps published
advisories to projects; it does not find new vulnerabilities.

## Run it (Docker Desktop must be running)

```powershell
copy .env.example .env      # then put your own passwords in .env
docker compose up -d --build
```

| What | Address |
|---|---|
| Dashboard | http://localhost:8080 |
| Grafana (user `admin`) | http://localhost:3000/d/installguard |
| Prometheus alerts | http://localhost:9090/alerts |
| RabbitMQ (user `installguard`) | http://localhost:15672 |

`inbox/demo.csv` is loaded on start. Add another CSV (`project,ecosystem,package,version`) to `inbox/`;
it is picked up on the next 5-minute run, or immediately with:

```powershell
docker compose exec ingestor python -m installguard.ingestor
```

## How data flows

cron (supercronic) → ingestor → raw JSON Lines in staging (SHA-256 + pending marker) → RabbitMQ
`batches.raw` → 4 workers (validate, normalise, merge aliases) → PostgreSQL in one transaction →
Redis → FastAPI WebSocket → dashboard. Prometheus and Grafana watch every part.

| File | Job |
|---|---|
| `installguard/ingestor.py` | due lookups, retries, backoff, circuit breaker, staging, publishing |
| `installguard/broker.py` | quorum queue, delivery limit, dead-letter queue |
| `installguard/transform.py` | validation, PEP 503 names, PEP 440 versions, alias merging |
| `installguard/worker.py` | checksum, idempotency, ack after commit, database outage handling |
| `installguard/store.py`, `schema.sql` | upserts, newer-wins rule, alerts sent once |
| `installguard/api.py`, `ui/` | REST snapshot, WebSocket, dashboard |

## Viva demonstrations

**Idempotency** (row and alert counts do not change):

```powershell
docker compose exec ingestor python -m installguard.replay
```

**Scaling** (rebuild from raw files with 1 worker, then 4):

```powershell
docker compose up -d --scale worker=1
docker compose exec ingestor python -m installguard.replay --reset
docker compose up -d --scale worker=4
docker compose exec ingestor python -m installguard.replay --reset
```

**Decoupling** (the queue holds work while the database is down):

```powershell
docker compose stop postgres
docker compose exec ingestor python -m installguard.replay
docker compose exec rabbitmq rabbitmqctl list_queues name messages
docker compose start postgres
```

**Fault tolerance:**

```powershell
docker compose kill worker
docker compose exec ingestor python -m installguard.replay --reset
docker compose up -d
```

**Poison batch** (goes to the dead-letter queue after 3 attempts, `DeadLetterGrowing` fires):

```powershell
docker compose exec ingestor python -c "from pathlib import Path; from installguard import broker; Path('/staging/raw/osv-poison-1.jsonl').write_text('x'); c,ch=broker.connect(); broker.publish(ch,dict(batch_id='osv-poison-1',source='osv',path='/staging/raw/osv-poison-1.jsonl',sha256='0'))"
docker compose exec ingestor rm /staging/raw/osv-poison-1.jsonl
```

**Circuit breaker** (stops after 3 failures; needs lookups that are due, so add a new CSV first):

```powershell
docker compose exec -e OSV_URL=http://unreachable.invalid ingestor python -m installguard.ingestor
```

## Tests

```powershell
pip install -r requirements.txt pytest
python -m pytest
```

## Differences from the proposal

The schedule is run by supercronic, a cron runner for containers, using the same crontab syntax.
