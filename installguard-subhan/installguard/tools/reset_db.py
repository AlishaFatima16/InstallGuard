"""Empty every InstallGuard table (used by the scaling test).

    python -m installguard.tools.reset_db --yes
"""

from __future__ import annotations

import argparse
import sys

import psycopg

from ..config import load_settings


def reset_tables(database_url: str) -> None:
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        conn.execute(
            "TRUNCATE alerts, affected, advisories, inventory, projects, package_versions, rejects, batches "
            "RESTART IDENTITY CASCADE"
        )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--yes", action="store_true", help="confirm")
    args = ap.parse_args(argv)
    if not args.yes:
        print("this deletes all InstallGuard rows; add --yes to confirm")
        return 2
    reset_tables(load_settings().database_url)
    print("tables emptied")
    return 0


if __name__ == "__main__":
    sys.exit(main())
