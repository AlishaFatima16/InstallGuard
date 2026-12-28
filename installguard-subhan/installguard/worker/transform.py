"""Pure transformations (proposal section 5). No I/O except reading the raw file.

* Validate and normalise CSV rows: ecosystem PyPI, PEP 503 names, one exact
  PEP 440 version, duplicates dropped, bad rows rejected with a reason.
* Check the shape of PyPI and OSV responses; an unreadable file or body fails
  the whole batch (BatchDataError -> nack -> eventually the dead-letter queue).
* Merge advisory aliases: group_key = CVE alias if any, else the smallest of
  the record's id and aliases.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from ..names import normalize_name, parse_exact_version
from ..staging import sha256_hex
from ..timeutil import parse_iso

CSV_HEADER = ["project", "ecosystem", "package", "version"]
MAX_PROJECT_LEN = 100


class BatchDataError(Exception):
    """The batch itself is bad (corrupt, unreadable, wrong shape): a poison batch."""


@dataclass
class Reject:
    row_no: int
    reason: str
    raw_row: str


@dataclass
class InventoryRow:
    package: str
    version: str
    row_no: int


@dataclass
class CsvResult:
    file: str
    fetched_at: datetime
    projects: dict[str, list[InventoryRow]]
    rejects: list[Reject]
    duplicates: int
    rows_in: int


@dataclass
class PypiObservation:
    package: str
    version: str
    fetched_at: datetime
    ok: bool
    pypi_status: str | None = None  # 'found' | 'not_found'
    yanked: bool = False
    yanked_reason: str | None = None
    error: str | None = None


@dataclass
class Advisory:
    advisory_id: str
    group_key: str
    aliases: list[str]
    summary: str | None
    modified: datetime | None


@dataclass
class OsvObservation:
    package: str
    version: str
    fetched_at: datetime
    ok: bool
    advisory_ids: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class BatchResult:
    source: str
    fetched_at: datetime | None
    rows_in: int
    csv: CsvResult | None = None
    pypi: list[PypiObservation] = field(default_factory=list)
    osv: list[OsvObservation] = field(default_factory=list)
    advisories: dict[str, Advisory] = field(default_factory=dict)

    @property
    def rejects(self) -> list[Reject]:
        return self.csv.rejects if self.csv else []


# --------------------------------------------------------------------- reading
def read_batch_file(path: Path, expected_sha256: str) -> list[dict]:
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise BatchDataError(f"raw file unreadable: {exc}") from None
    actual = sha256_hex(data)
    if actual != expected_sha256:
        raise BatchDataError(f"sha256 mismatch: expected {expected_sha256[:12]}..., got {actual[:12]}...")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise BatchDataError("raw file is not UTF-8") from None
    records = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise BatchDataError(f"line {line_no}: invalid JSON ({exc.msg})") from None
        if not isinstance(obj, dict):
            raise BatchDataError(f"line {line_no}: expected a JSON object")
        records.append(obj)
    if not records:
        raise BatchDataError("raw file is empty")
    return records


def transform(source: str, records: list[dict]) -> BatchResult:
    if source == "csv":
        return _transform_csv(records)
    if source == "pypi":
        return _transform_pypi(records)
    if source == "osv":
        return _transform_osv(records)
    raise BatchDataError(f"unknown source {source!r}")


# ------------------------------------------------------------------------ CSV
def _transform_csv(records: list[dict]) -> BatchResult:
    if len(records) != 1:
        raise BatchDataError("a CSV batch must hold exactly one file")
    rec = records[0]
    body = rec.get("body")
    if not isinstance(body, str):
        raise BatchDataError(f"CSV file {rec.get('file')!r} is unreadable (not UTF-8 text)")
    fetched_at = _timestamp(rec.get("fetched_at"), "fetched_at")
    body = body.lstrip("﻿")

    reader = csv.reader(io.StringIO(body))
    try:
        header = next(reader)
    except StopIteration:
        raise BatchDataError("CSV file is empty") from None
    except csv.Error as exc:
        raise BatchDataError(f"CSV unreadable: {exc}") from None
    if [h.strip().lower() for h in header] != CSV_HEADER:
        raise BatchDataError(f"CSV header must be {','.join(CSV_HEADER)}, got {','.join(header)!r}")

    projects: dict[str, list[InventoryRow]] = {}
    rejects: list[Reject] = []
    seen: set[tuple[str, str, str]] = set()
    duplicates = 0
    rows_in = 0
    try:
        for row in reader:
            row_no = reader.line_num
            if not row or all(not c.strip() for c in row):
                continue
            rows_in += 1
            raw_row = ",".join(row)
            if len(row) != 4:
                rejects.append(Reject(row_no, f"expected 4 fields, got {len(row)}", raw_row))
                continue
            project, ecosystem, package, version = (c.strip() for c in row)
            if not project:
                rejects.append(Reject(row_no, "missing project", raw_row))
                continue
            if len(project) > MAX_PROJECT_LEN:
                rejects.append(Reject(row_no, f"project name longer than {MAX_PROJECT_LEN}", raw_row))
                continue
            if ecosystem.lower() != "pypi":
                rejects.append(Reject(row_no, f"unsupported ecosystem {ecosystem!r} (only PyPI)", raw_row))
                continue
            try:
                name = normalize_name(package)
                exact = parse_exact_version(version)
            except ValueError as exc:
                rejects.append(Reject(row_no, str(exc), raw_row))
                continue
            key = (project, name, exact)
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
            projects.setdefault(project, []).append(InventoryRow(name, exact, row_no))
    except csv.Error as exc:
        raise BatchDataError(f"CSV unreadable: {exc}") from None

    result = CsvResult(
        file=str(rec.get("file", "")),
        fetched_at=fetched_at,
        projects=projects,
        rejects=rejects,
        duplicates=duplicates,
        rows_in=rows_in,
    )
    return BatchResult(source="csv", fetched_at=fetched_at, rows_in=rows_in, csv=result)


# ----------------------------------------------------------------------- PyPI
def _transform_pypi(records: list[dict]) -> BatchResult:
    observations = []
    for i, rec in enumerate(records, start=1):
        package, version = _lookup(rec, i)
        fetched_at = _timestamp(rec.get("fetched_at"), f"record {i} fetched_at")
        status = rec.get("status")
        error = rec.get("error")
        if error or status not in (200, 404):
            observations.append(
                PypiObservation(package, version, fetched_at, ok=False, error=f"pypi: {error or f'HTTP {status}'}")
            )
            continue
        if status == 404:
            observations.append(PypiObservation(package, version, fetched_at, ok=True, pypi_status="not_found"))
            continue
        data = _json_body(rec, i)
        info = data.get("info")
        if not isinstance(info, dict):
            raise BatchDataError(f"record {i}: PyPI response has no 'info' object")
        yanked = info.get("yanked", False)
        if not isinstance(yanked, bool):
            raise BatchDataError(f"record {i}: info.yanked is not a boolean")
        reason = info.get("yanked_reason")
        observations.append(
            PypiObservation(
                package,
                version,
                fetched_at,
                ok=True,
                pypi_status="found",
                yanked=yanked,
                yanked_reason=reason if isinstance(reason, str) and reason else None,
            )
        )
    return BatchResult(
        source="pypi",
        fetched_at=max(o.fetched_at for o in observations),
        rows_in=len(records),
        pypi=observations,
    )


# ------------------------------------------------------------------------ OSV
def group_key_for(advisory_id: str, aliases: list[str]) -> str:
    ids = [advisory_id, *aliases]
    cves = sorted(x for x in ids if x.upper().startswith("CVE-"))
    return cves[0] if cves else min(ids)


def _transform_osv(records: list[dict]) -> BatchResult:
    # Group the pages of each lookup, keeping their order.
    lookups: dict[tuple[str, str], list[tuple[int, dict]]] = {}
    for i, rec in enumerate(records, start=1):
        lookups.setdefault(_lookup(rec, i), []).append((i, rec))

    observations: list[OsvObservation] = []
    advisories: dict[str, Advisory] = {}
    for (package, version), pages in lookups.items():
        fetched_at = max(_timestamp(r.get("fetched_at"), f"record {i} fetched_at") for i, r in pages)
        failed = next((r for _, r in pages if r.get("error") or r.get("status") != 200), None)
        if failed is not None:
            err = failed.get("error") or f"HTTP {failed.get('status')}"
            observations.append(OsvObservation(package, version, fetched_at, ok=False, error=f"osv: {err}"))
            continue
        ids: list[str] = []
        for i, rec in pages:
            data = _json_body(rec, i)
            vulns = data.get("vulns", [])
            if not isinstance(vulns, list):
                raise BatchDataError(f"record {i}: 'vulns' is not a list")
            for v in vulns:
                adv = _advisory(v, i)
                advisories[adv.advisory_id] = adv
                if adv.advisory_id not in ids:
                    ids.append(adv.advisory_id)
        observations.append(OsvObservation(package, version, fetched_at, ok=True, advisory_ids=ids))
    return BatchResult(
        source="osv",
        fetched_at=max(o.fetched_at for o in observations),
        rows_in=len(observations),
        osv=observations,
        advisories=advisories,
    )


def _advisory(v, i: int) -> Advisory:
    if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not v["id"]:
        raise BatchDataError(f"record {i}: vulnerability without a string 'id'")
    aliases = v.get("aliases") or []
    if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
        raise BatchDataError(f"record {i}: aliases of {v['id']} is not a list of strings")
    summary = v.get("summary")
    modified = None
    if isinstance(v.get("modified"), str):
        try:
            modified = parse_iso(v["modified"])
        except ValueError:
            modified = None
    aliases = sorted(set(aliases) - {v["id"]})
    return Advisory(
        advisory_id=v["id"],
        group_key=group_key_for(v["id"], aliases),
        aliases=aliases,
        summary=summary if isinstance(summary, str) and summary else None,
        modified=modified,
    )


# -------------------------------------------------------------------- helpers
def _lookup(rec: dict, i: int) -> tuple[str, str]:
    lookup = rec.get("lookup")
    if not isinstance(lookup, dict):
        raise BatchDataError(f"record {i}: missing 'lookup'")
    try:
        return normalize_name(lookup.get("package")), parse_exact_version(lookup.get("version"))
    except (ValueError, TypeError, AttributeError) as exc:
        raise BatchDataError(f"record {i}: bad lookup ({exc})") from None


def _json_body(rec: dict, i: int) -> dict:
    body = rec.get("body")
    if not isinstance(body, str):
        raise BatchDataError(f"record {i}: missing response body")
    try:
        data = json.loads(body) if body.strip() else {}
    except json.JSONDecodeError as exc:
        raise BatchDataError(f"record {i}: response body is not JSON ({exc.msg})") from None
    if not isinstance(data, dict):
        raise BatchDataError(f"record {i}: response body is not a JSON object")
    return data


def _timestamp(value, what: str) -> datetime:
    try:
        return parse_iso(value)
    except (ValueError, TypeError):
        raise BatchDataError(f"{what}: not a valid timestamp ({value!r})") from None
