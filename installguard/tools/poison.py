"""Make a poison batch for the observability test (corrupt raw file -> DLQ).

    python -m installguard.tools.poison                    # stage a new, corrupt batch and publish it
    python -m installguard.tools.poison --corrupt <batch>  # corrupt an existing raw file and republish it

The worker fails the batch on each delivery; the 3rd failed delivery goes to
batches.dead, the batch is marked 'failed' and DeadLetterGrowing fires.
"""

from __future__ import annotations

import argparse
import sys

from ..config import load_settings
from ..rabbit import Publisher
from ..staging import Staging, atomic_write_bytes, new_batch_id, sha256_hex


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corrupt", metavar="BATCH_ID", help="append garbage to this staged batch and republish it")
    args = ap.parse_args(argv)

    cfg = load_settings()
    staging = Staging(cfg.staging_dir).ensure()
    if args.corrupt:
        path = staging.raw / f"{args.corrupt}.jsonl"
        if not path.exists():
            print("no such staged batch:", path)
            return 1
        original_sha = sha256_hex(path.read_bytes())
        with open(path, "ab") as fh:
            fh.write(b"{this line is not json\n")
        message = {
            "batch_id": args.corrupt,
            "source": args.corrupt.split("-")[2],
            "path": f"raw/{path.name}",
            "sha256": original_sha,  # no longer matches: the worker detects the corruption
        }
    else:
        batch_id = new_batch_id("osv")
        data = b'{"lookup": {"package": "requests", "version": "2.19.1"}, "status": 200, "body": "{broken\n'
        rel = f"raw/{batch_id}.jsonl"
        atomic_write_bytes(staging.root / rel, data)
        message = {"batch_id": batch_id, "source": "osv", "path": rel, "sha256": sha256_hex(data)}

    pub = Publisher(cfg.rabbitmq_url, cfg.queue_max_length, cfg.delivery_limit)
    try:
        ok = pub.publish(message)
    finally:
        pub.close()
    print(("published" if ok else "broker refused"), message["batch_id"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
