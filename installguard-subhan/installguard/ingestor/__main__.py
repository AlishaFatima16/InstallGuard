"""`python -m installguard.ingestor`: one run, then exit (started by the scheduler)."""

from __future__ import annotations

import json
import logging
import sys
import time
from dataclasses import asdict

from ..config import load_settings
from ..staging import atomic_write_json, read_json
from .metrics import push_run_metrics
from .run import Ingestor


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("pika").setLevel(logging.WARNING)  # pika logs every socket step at INFO
    cfg = load_settings()
    log = logging.getLogger("installguard.ingestor")
    t0 = time.time()
    ingestor = Ingestor(cfg)
    ok = True
    try:
        report = ingestor.run()
    except Exception:  # noqa: BLE001 - still push metrics so IngestStale can fire
        log.exception("ingestor run crashed")
        report, ok = ingestor.report, False
    if report.skipped_locked:
        return 0
    success_file = ingestor.staging.state / "last_success.json"
    if ok:
        atomic_write_json(success_file, {"ts": time.time()})
    last_success = (read_json(success_file, default={}) or {}).get("ts")
    push_run_metrics(cfg.pushgateway_url, report, time.time() - t0, last_success)
    log.info("run finished: %s", json.dumps(asdict(report)))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
