"""`python -m installguard.worker`: consume batches.raw until stopped."""

from __future__ import annotations

import logging

from prometheus_client import start_http_server

from ..config import load_settings
from .consumer import Worker


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("pika").setLevel(logging.WARNING)
    cfg = load_settings()
    start_http_server(cfg.worker_metrics_port)
    Worker(cfg).run_forever()


if __name__ == "__main__":
    main()
