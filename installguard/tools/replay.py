"""Replay staged batches into batches.raw (scaling and idempotency tests).

    python -m installguard.tools.replay --count 50              # idempotency: nothing changes
    python -m installguard.tools.replay --count 50 --reset-db --yes   # scaling: reprocess from empty tables

Batches are replayed oldest first. --reset-db empties every InstallGuard table
first, so workers really process the batches again and drain time can be
compared between 1 and 4 workers. Final counts must be identical.
"""

from __future__ import annotations

import argparse
import sys

from ..config import load_settings
from ..rabbit import Publisher
from ..staging import Staging, sha256_hex
from .counts import print_counts
from .reset_db import reset_tables


def failed_batch_ids(database_url: str) -> set[str]:
    import psycopg

    try:
        with psycopg.connect(database_url, connect_timeout=5) as conn:
            return {r[0] for r in conn.execute("SELECT batch_id FROM batches WHERE status = 'failed'")}
    except psycopg.OperationalError:
        return set()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--count", type=int, default=50, help="number of staged batches to replay (oldest first)")
    ap.add_argument("--reset-db", action="store_true", help="empty all InstallGuard tables first")
    ap.add_argument("--yes", action="store_true", help="confirm --reset-db")
    ap.add_argument("--include-failed", action="store_true",
                    help="also replay batches already marked 'failed' (poison batches go to the DLQ again)")
    args = ap.parse_args(argv)

    cfg = load_settings()
    staging = Staging(cfg.staging_dir)
    # Look up poison batches before any reset, so they are not replayed into the DLQ again.
    failed = set() if args.include_failed else failed_batch_ids(cfg.database_url)
    candidates = sorted(staging.raw.glob("b-*.jsonl"))
    files = [p for p in candidates if p.stem not in failed][: args.count]
    if failed & {p.stem for p in candidates}:
        print(f"skipping {len(failed & {p.stem for p in candidates})} failed batch(es); use --include-failed to replay them")
    if not files:
        print("no staged batches found in", staging.raw)
        return 1

    if args.reset_db:
        if not args.yes:
            print("--reset-db deletes all InstallGuard rows; add --yes to confirm")
            return 2
        reset_tables(cfg.database_url)
        print("tables emptied")

    pub = Publisher(cfg.rabbitmq_url, cfg.queue_max_length, cfg.delivery_limit)
    sent = 0
    try:
        for path in files:
            batch_id = path.stem
            source = batch_id.split("-")[2]
            message = {
                "batch_id": batch_id,
                "source": source,
                "path": f"raw/{path.name}",
                "sha256": sha256_hex(path.read_bytes()),
            }
            if not pub.publish(message):
                print(f"broker refused {batch_id} (queue full?) after {sent} messages")
                break
            sent += 1
    finally:
        pub.close()
    print(f"replayed {sent} batches")
    print_counts(cfg.database_url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
