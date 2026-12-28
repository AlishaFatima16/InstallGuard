"""The ingestor's own record of fetch times (staging/state/fetch_state.json).

It decides which lookups are due without asking the workers, so the ingestor
never refetches a pair just because workers are behind.

A lookup is due when it is
  * new (never fetched),
  * a failed lookup whose backoff has passed (15 min, doubling to 6 h, +-10 % jitter), or
  * older than its source's TTL (OSV 6 h, PyPI 24 h).
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from ..names import pair_key
from ..staging import atomic_write_json, read_json
from ..timeutil import parse_iso, to_iso

SOURCES = ("osv", "pypi")


@dataclass
class DueSelection:
    selected: list[tuple[str, str]]
    over_budget: int  # due but beyond this run's per-API budget


def backoff_delay(failures: int, base: timedelta, cap: timedelta, rng: random.Random) -> timedelta:
    """15 min, 30 min, 1 h ... capped at 6 h, then +-10 % jitter."""
    raw = base * (2 ** max(0, failures - 1))
    delay = min(raw, cap)
    return delay * rng.uniform(0.9, 1.1)


class FetchState:
    def __init__(self, path: Path):
        self.path = Path(path)
        data = read_json(self.path, default={}) or {}
        self.lookups: dict[str, dict[str, dict]] = {s: dict(data.get(s, {})) for s in SOURCES}
        self.csv_seen: dict[str, str] = dict(data.get("csv", {}))

    def save(self) -> None:
        atomic_write_json(self.path, {**self.lookups, "csv": self.csv_seen})

    def entry(self, source: str, package: str, version: str) -> dict | None:
        return self.lookups[source].get(pair_key(package, version))

    def select_due(
        self,
        source: str,
        pairs: list[tuple[str, str]],
        now: datetime,
        ttl: timedelta,
        limit: int,
    ) -> DueSelection:
        ranked = []
        for package, version in pairs:
            e = self.entry(source, package, version)
            if e is None or not e.get("last_success_at") and not e.get("failures"):
                ranked.append((0, "", package, version))  # new
            elif e.get("failures"):
                retry_at = e.get("next_retry_at")
                if retry_at is None or parse_iso(retry_at) <= now:
                    ranked.append((1, retry_at or "", package, version))  # failed, backoff passed
            else:
                last = parse_iso(e["last_success_at"])
                if now - last >= ttl:
                    ranked.append((2, e["last_success_at"], package, version))  # stale
        ranked.sort()
        selected = [(p, v) for _, _, p, v in ranked[:limit]]
        return DueSelection(selected=selected, over_budget=max(0, len(ranked) - limit))

    def record_success(self, source: str, package: str, version: str, now: datetime) -> None:
        self.lookups[source][pair_key(package, version)] = {
            "last_success_at": to_iso(now),
            "last_attempt_at": to_iso(now),
            "failures": 0,
            "next_retry_at": None,
            "last_error": None,
        }

    def record_failure(
        self,
        source: str,
        package: str,
        version: str,
        now: datetime,
        error: str,
        base: timedelta,
        cap: timedelta,
        rng: random.Random,
    ) -> None:
        key = pair_key(package, version)
        prev = self.lookups[source].get(key) or {}
        failures = int(prev.get("failures") or 0) + 1
        self.lookups[source][key] = {
            "last_success_at": prev.get("last_success_at"),
            "last_attempt_at": to_iso(now),
            "failures": failures,
            "next_retry_at": to_iso(now + backoff_delay(failures, base, cap, rng)),
            "last_error": error,
        }
