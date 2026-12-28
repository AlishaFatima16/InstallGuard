import json

import pytest

from installguard import transform

CSV = """project,ecosystem,package,version
demo,PyPI,Requests,2.19.1
demo,PyPI,requests,2.19.1
demo,PyPI,django,>=2.0
demo,npm,left-pad,1.0
,PyPI,flask,1.0
demo,PyPI,../etc,1.0
"""


def test_bad_rows_are_rejected_and_duplicates_dropped():
    rows, rejects = transform.inventory(CSV)
    assert rows == [("demo", "requests", "2.19.1")]
    assert [number for number, _ in rejects] == [4, 5, 6, 7]


def test_unreadable_file_fails_the_batch():
    with pytest.raises(transform.BadBatch):
        transform.inventory("a,b\n1,2\n")


def test_aliases_of_one_cve_share_a_group():
    a = {"id": "GHSA-x84v-xcm2-53pg", "aliases": ["CVE-2018-18074", "PYSEC-2018-28"]}
    b = {"id": "PYSEC-2018-28", "aliases": ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"]}
    line = {"package": "requests", "version": "2.19.1", "fetched_at": "2026-12-28T00:00:00+00:00",
            "status": 200, "body": [json.dumps({"vulns": [a]}), json.dumps({"vulns": [b]})]}
    found = transform.lookup("osv", line)["advisories"]
    assert len(found) == 2 and {f["group_key"] for f in found} == {"CVE-2018-18074"}


def test_missing_package_is_recorded():
    line = {"package": "nope", "version": "1.0", "fetched_at": "x", "status": 404, "body": [""]}
    assert transform.lookup("pypi", line)["status"] == 404
