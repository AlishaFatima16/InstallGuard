"""Publish every staged raw batch again, for the idempotency and scaling demos.

python -m installguard.replay            replay: counts must not change
python -m installguard.replay --reset    empty the tables first, then rebuild from raw files
"""

import hashlib
import os
import sys
from pathlib import Path

import psycopg

from . import broker

root = Path(os.environ.get("STAGING_DIR", "/staging"))
if "--reset" in sys.argv:
    with psycopg.connect(os.environ["DATABASE_URL"]) as db:
        db.execute("TRUNCATE rejects, batches, inventory, projects, affected, advisories, "
                   "package_versions, alerts")
connection, channel = broker.connect()
files = sorted((root / "raw").glob("*.jsonl"), key=lambda p: p.stat().st_mtime)
for path in files:
    broker.publish(channel, {"batch_id": path.stem, "source": path.stem.split("-")[0], "path": str(path),
                             "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
connection.close()
print(f"replayed {len(files)} batches")
