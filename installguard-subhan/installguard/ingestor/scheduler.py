"""Cron for the ingestor container: start one run every 5 minutes (*/5 * * * *).

Each tick launches `python -m installguard.ingestor` as a separate process,
exactly as cron would. Ticks are aligned to the wall clock. If a run is still
going at the next tick, the new process finds the run lock taken and exits,
so runs never overlap.

INGEST_INTERVAL_SECONDS (default 300) shortens the cycle for demos.
RUN_ON_START=1 (default) also runs once at container start.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import time

log = logging.getLogger("installguard.scheduler")


def next_tick(now: float, interval: int) -> float:
    return (int(now) // interval + 1) * interval


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    interval = int(os.environ.get("INGEST_INTERVAL_SECONDS", "300"))
    children: list[subprocess.Popen] = []

    def launch() -> None:
        log.info("starting ingestor run")
        children.append(subprocess.Popen([sys.executable, "-m", "installguard.ingestor"]))

    if os.environ.get("RUN_ON_START", "1") == "1":
        launch()
    while True:
        wake = next_tick(time.time(), interval)
        while time.time() < wake:
            time.sleep(min(5.0, max(0.1, wake - time.time())))
            children[:] = [c for c in children if c.poll() is None]  # reap finished runs
        launch()


if __name__ == "__main__":
    main()
