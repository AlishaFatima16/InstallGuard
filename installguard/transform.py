"""Pure transformations: validate, normalise and merge. No database or network here."""

import csv
import io
import json
import re

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

MAX_PAIRS = 100
NAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")


class BadBatch(ValueError):
    """The batch cannot be read at all, so it goes to the dead-letter queue."""


def pair(package, version):
    """Normalised (package, exact version), or ValueError with the reason."""
    package, version = (package or "").strip(), (version or "").strip()
    if not NAME.match(package):
        raise ValueError("invalid package name")
    try:
        return canonicalize_name(package), str(Version(version))
    except InvalidVersion:
        raise ValueError("version must be one exact PEP 440 version") from None


def inventory(text):
    """Parse a CSV inventory into (rows, rejects). One bad row never stops the file."""
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    if not {"project", "ecosystem", "package", "version"} <= set(reader.fieldnames or []):
        raise BadBatch("CSV needs the columns project,ecosystem,package,version")
    rows, rejects, pairs = set(), [], set()
    for number, row in enumerate(reader, start=2):
        try:
            project = (row["project"] or "").strip()
            if not project:
                raise ValueError("project is empty")
            if (row["ecosystem"] or "").strip().lower() != "pypi":
                raise ValueError("ecosystem must be PyPI")
            package, version = pair(row["package"], row["version"])
            if (package, version) not in pairs and len(pairs) >= MAX_PAIRS:
                raise ValueError(f"more than {MAX_PAIRS} package-version pairs")
            pairs.add((package, version))
            rows.add((project, package, version))
        except ValueError as error:
            rejects.append((number, str(error)))
    return sorted(rows), rejects


def group_key(record):
    """CVE alias if there is one, else the smallest id, so copies of one flaw count once."""
    ids = [record["id"], *record.get("aliases", [])]
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    return cves[0] if cves else min(ids)


def lookup(source, line):
    """One stored API response. Returns a dict the worker can write."""
    package, version = pair(line["package"], line["version"])
    out = {"package": package, "version": version, "fetched_at": line["fetched_at"],
           "error": line.get("error")}
    if out["error"]:
        return out
    if source == "pypi":
        if line["status"] == 404:
            return {**out, "status": 404, "yanked": False, "reason": None}
        info = json.loads(line["body"][0])["info"]
        return {**out, "status": line["status"], "yanked": bool(info.get("yanked")),
                "reason": info.get("yanked_reason")}
    records = {}
    for body in line["body"]:  # one body per result page
        for item in json.loads(body).get("vulns", []):
            records[item["id"]] = {
                "id": item["id"], "group_key": group_key(item), "aliases": item.get("aliases", []),
                "summary": item.get("summary"), "modified": item.get("modified")}
    return {**out, "advisories": [records[key] for key in sorted(records)]}
