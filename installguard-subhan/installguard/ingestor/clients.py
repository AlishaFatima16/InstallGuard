"""PyPI and OSV API clients (proposal sections 3 and 7).

* 10 s timeout, at most 2 retries with exponential backoff + jitter,
  honouring Retry-After on 429/503.
* A per-source circuit breaker opens after 3 failed lookups in a row and
  stays open for the rest of the run; the remaining lookups are deferred.
* Every HTTP response is kept exactly as received (status + body text), one
  JSON Lines record per response, including failed lookups.
"""

from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from typing import Callable

import httpx

from ..timeutil import to_iso, utcnow

MAX_OSV_PAGES = 20


@dataclass
class LookupResult:
    package: str
    version: str
    ok: bool
    records: list[dict] = field(default_factory=list)
    error: str | None = None


class Breaker:
    """Opens after `threshold` consecutive failures; stays open for this run."""

    def __init__(self, threshold: int = 3):
        self.threshold = threshold
        self.consecutive_failures = 0
        self.open = False

    def record(self, ok: bool) -> None:
        if ok:
            self.consecutive_failures = 0
            return
        self.consecutive_failures += 1
        if self.consecutive_failures >= self.threshold:
            self.open = True


def _retry_after_seconds(resp: httpx.Response) -> float | None:
    value = resp.headers.get("Retry-After")
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        try:
            when = parsedate_to_datetime(value)
            return max(0.0, (when - utcnow()).total_seconds())
        except (TypeError, ValueError):
            return None


class HttpFetcher:
    def __init__(
        self,
        client: httpx.Client,
        timeout: float = 10.0,
        retries: int = 2,
        backoff_base: float = 1.0,
        max_wait: float = 30.0,
        sleep: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
    ):
        self.client = client
        self.timeout = timeout
        self.retries = retries
        self.backoff_base = backoff_base
        self.max_wait = max_wait
        self.sleep = sleep
        self.rng = rng or random.Random()

    def request(self, method: str, url: str, **kwargs) -> tuple[httpx.Response | None, str | None]:
        """Return (last response, error). error is None for a usable response."""
        resp: httpx.Response | None = None
        error: str | None = None
        for attempt in range(self.retries + 1):
            retry_after = None
            try:
                resp = self.client.request(method, url, timeout=self.timeout, **kwargs)
            except httpx.HTTPError as exc:
                resp, error = None, f"{type(exc).__name__}: {exc}"[:300]
            else:
                if resp.status_code == 429 or resp.status_code >= 500:
                    error = f"HTTP {resp.status_code}"
                    retry_after = _retry_after_seconds(resp)
                else:
                    return resp, None
            if attempt < self.retries:
                delay = retry_after
                if delay is None:
                    delay = self.backoff_base * (2**attempt) * self.rng.uniform(0.5, 1.5)
                self.sleep(min(delay, self.max_wait))
        return resp, error


def _record(package, version, method, url, payload, resp, error, page=0) -> dict:
    return {
        "lookup": {"package": package, "version": version},
        "request": {"method": method, "url": url, **({"json": payload} if payload is not None else {})},
        "page": page,
        "status": resp.status_code if resp is not None else None,
        "fetched_at": to_iso(utcnow()),
        "body": resp.text if resp is not None else None,
        "error": error,
    }


def fetch_pypi(fetcher: HttpFetcher, base_url: str, package: str, version: str) -> LookupResult:
    url = f"{base_url}/{package}/{version}/json"
    resp, error = fetcher.request("GET", url, follow_redirects=True)
    if error is None and resp is not None and resp.status_code not in (200, 404):
        error = f"HTTP {resp.status_code}"
    rec = _record(package, version, "GET", url, None, resp, error)
    return LookupResult(package, version, ok=error is None, records=[rec], error=error)


def fetch_osv(fetcher: HttpFetcher, url: str, package: str, version: str) -> LookupResult:
    """POST /v1/query, resending with page_token while next_page_token is returned."""
    records: list[dict] = []
    page_token = None
    for page in range(MAX_OSV_PAGES):
        payload = {"package": {"name": package, "ecosystem": "PyPI"}, "version": version}
        if page_token:
            payload["page_token"] = page_token
        resp, error = fetcher.request("POST", url, json=payload)
        if error is None and resp is not None and resp.status_code != 200:
            error = f"HTTP {resp.status_code}"
        records.append(_record(package, version, "POST", url, payload, resp, error, page))
        if error is not None:
            return LookupResult(package, version, ok=False, records=records, error=error)
        try:
            page_token = json.loads(resp.text).get("next_page_token")
        except (ValueError, AttributeError):
            page_token = None  # the worker validates the body; keep it as received
        if not page_token:
            return LookupResult(package, version, ok=True, records=records)
    error = f"more than {MAX_OSV_PAGES} result pages"
    return LookupResult(package, version, ok=False, records=records, error=error)
