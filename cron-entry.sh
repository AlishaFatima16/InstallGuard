#!/bin/sh
set -e
echo "${INGEST_CRON:-*/5 * * * *} cd /app && python -m installguard.ingestor" > /tmp/crontab
python -m installguard.ingestor || true
exec /usr/local/bin/supercronic /tmp/crontab
