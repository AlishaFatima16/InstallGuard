"""Print row counts per table (compare before/after a replay).

    python -m installguard.tools.counts
"""

from __future__ import annotations

import sys

import psycopg

from ..config import load_settings

TABLES = ["batches", "rejects", "projects", "inventory", "package_versions", "advisories", "affected", "alerts"]


def counts(database_url: str) -> dict[str, int]:
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        out = {t: conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in TABLES}
        out["batches_done"] = conn.execute("SELECT count(*) FROM batches WHERE status = 'done'").fetchone()[0]
        out["batches_failed"] = conn.execute("SELECT count(*) FROM batches WHERE status = 'failed'").fetchone()[0]
    return out


def print_counts(database_url: str) -> None:
    for name, value in counts(database_url).items():
        print(f"{name:18} {value}")


def main() -> int:
    print_counts(load_settings().database_url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
