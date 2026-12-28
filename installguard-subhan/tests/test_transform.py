import json

import pytest

from installguard.names import normalize_name, parse_exact_version
from installguard.staging import encode_jsonl, sha256_hex
from installguard.worker.transform import (
    BatchDataError,
    group_key_for,
    read_batch_file,
    transform,
)

from conftest import VULN_GHSA, VULN_OTHER, VULN_PYSEC, csv_record, osv_record, pypi_record


# ------------------------------------------------------------- names/versions
@pytest.mark.parametrize("raw,expected", [
    ("Requests", "requests"), ("scikit_learn", "scikit-learn"), ("zope.interface", "zope-interface"),
    ("Foo__Bar--baz", "foo-bar-baz"),
])
def test_pep503_normalisation(raw, expected):
    assert normalize_name(raw) == expected


@pytest.mark.parametrize("bad", ["", "-leading", "has space", "bad!name"])
def test_invalid_names_rejected(bad):
    with pytest.raises(ValueError):
        normalize_name(bad)


@pytest.mark.parametrize("raw,expected", [("2.19.1", "2.19.1"), ("==0.12.2", "0.12.2"), (" 1.0 ", "1.0"),
                                          ("1.0.0rc1", "1.0.0rc1")])
def test_exact_versions_accepted(raw, expected):
    assert parse_exact_version(raw) == expected


@pytest.mark.parametrize("bad", [">=2.0", "~=1.4", "1.*", "!=1.0", "1.0,<2", "", "not-a-version", "===1.0"])
def test_ranges_and_garbage_rejected(bad):
    with pytest.raises(ValueError):
        parse_exact_version(bad)


# ----------------------------------------------------------------------- CSV
def test_csv_validates_normalises_and_dedupes():
    body = (
        "project,ecosystem,package,version\n"
        "demo-portal,PyPI,Requests,2.19.1\n"
        "demo-portal,pypi,requests,==2.19.1\n"     # duplicate after normalisation
        "demo-portal,npm,left-pad,1.3.0\n"          # wrong ecosystem
        "demo-portal,PyPI,pandas,>=2.0\n"           # not exact
        "demo-portal,PyPI,flask\n"                  # missing field
        ",PyPI,flask,1.0\n"                         # missing project
        "ml-service,PyPI,scikit_learn,1.5.0\n"
    )
    r = transform("csv", [csv_record(body)])
    assert r.csv.projects.keys() == {"demo-portal", "ml-service"}
    assert [(x.package, x.version) for x in r.csv.projects["demo-portal"]] == [("requests", "2.19.1")]
    assert [(x.package, x.version) for x in r.csv.projects["ml-service"]] == [("scikit-learn", "1.5.0")]
    assert r.csv.duplicates == 1
    reasons = {rej.row_no: rej.reason for rej in r.csv.rejects}
    assert set(reasons) == {4, 5, 6, 7}
    assert "ecosystem" in reasons[4] and "exact" in reasons[5] and "4 fields" in reasons[6]
    assert r.rows_in == 7


def test_csv_with_bom_and_crlf_is_read():
    body = "﻿project,ecosystem,package,version\r\nx,PyPI,click,8.1.7\r\n"
    r = transform("csv", [csv_record(body)])
    assert [(i.package, i.version) for i in r.csv.projects["x"]] == [("click", "8.1.7")]


@pytest.mark.parametrize("body", ["", "name,version\nfoo,1.0\n"])
def test_csv_bad_header_fails_the_batch(body):
    with pytest.raises(BatchDataError):
        transform("csv", [csv_record(body)])


def test_csv_not_utf8_fails_the_batch():
    with pytest.raises(BatchDataError):
        transform("csv", [{"file": "x.csv", "fetched_at": "2026-12-08T10:00:00Z", "body": None, "body_base64": "//4="}])


# ---------------------------------------------------------------------- PyPI
def test_pypi_statuses():
    r = transform("pypi", [
        pypi_record("requests", "2.19.1"),
        pypi_record("requests", "2.32.0", yanked=True, reason="conflicts with CVE-2024-35195 mitigation"),
        pypi_record("flask-securex", "1.0", status=404),
        pypi_record("numpy", "2.1.0", error="ConnectTimeout: timed out"),
        pypi_record("click", "8.1.7", status=403, body="forbidden"),
    ])
    by = {(o.package, o.version): o for o in r.pypi}
    assert by[("requests", "2.19.1")].pypi_status == "found" and not by[("requests", "2.19.1")].yanked
    assert by[("requests", "2.32.0")].yanked and "CVE-2024-35195" in by[("requests", "2.32.0")].yanked_reason
    assert by[("flask-securex", "1.0")].pypi_status == "not_found"
    assert not by[("numpy", "2.1.0")].ok and "timed out" in by[("numpy", "2.1.0")].error
    assert not by[("click", "8.1.7")].ok and "403" in by[("click", "8.1.7")].error


def test_pypi_bad_shape_fails_the_batch():
    with pytest.raises(BatchDataError):
        transform("pypi", [pypi_record("requests", "2.19.1", body='{"no_info": true}')])
    with pytest.raises(BatchDataError):
        transform("pypi", [pypi_record("requests", "2.19.1", body="<html>not json")])


# ----------------------------------------------------------------------- OSV
def test_group_key_prefers_cve_then_smallest_id():
    assert group_key_for("GHSA-x84v-xcm2-53pg", ["PYSEC-2018-28", "CVE-2018-18074"]) == "CVE-2018-18074"
    assert group_key_for("PYSEC-2020-1", ["GHSA-aaaa-bbbb-cccc"]) == "GHSA-aaaa-bbbb-cccc"
    assert group_key_for("PYSEC-2020-1", []) == "PYSEC-2020-1"


def test_osv_merges_aliases_and_pages():
    r = transform("osv", [
        osv_record("requests", "2.19.1", [VULN_GHSA], page=0, next_token="tok"),
        osv_record("requests", "2.19.1", [VULN_PYSEC, VULN_OTHER], page=1),
        osv_record("numpy", "2.1.0", []),
    ])
    obs = {(o.package, o.version): o for o in r.osv}
    assert obs[("requests", "2.19.1")].advisory_ids == ["GHSA-x84v-xcm2-53pg", "PYSEC-2018-28", "GHSA-9hjg-9r4m-mvj7"]
    assert obs[("numpy", "2.1.0")].ok and obs[("numpy", "2.1.0")].advisory_ids == []
    groups = {a.group_key for a in r.advisories.values()}
    assert groups == {"CVE-2018-18074", "CVE-2024-47081"}  # GHSA + PYSEC copies count once
    assert r.advisories["GHSA-x84v-xcm2-53pg"].summary.startswith("Requests")


def test_osv_failed_page_marks_lookup_failed():
    r = transform("osv", [
        osv_record("requests", "2.19.1", [VULN_GHSA], next_token="t"),
        osv_record("requests", "2.19.1", error="HTTP 503", page=1),
    ])
    assert not r.osv[0].ok and "503" in r.osv[0].error


def test_osv_bad_vuln_fails_the_batch():
    with pytest.raises(BatchDataError):
        transform("osv", [osv_record("requests", "2.19.1", body=json.dumps({"vulns": [{"aliases": []}]}))])


# --------------------------------------------------------------- raw file I/O
def test_read_batch_file_checks_sha_and_json(tmp_path):
    data = encode_jsonl([osv_record("requests", "2.19.1")])
    path = tmp_path / "b.jsonl"
    path.write_bytes(data)
    assert len(read_batch_file(path, sha256_hex(data))) == 1
    with pytest.raises(BatchDataError, match="sha256"):
        read_batch_file(path, "0" * 64)
    path.write_bytes(data + b"{oops\n")
    with pytest.raises(BatchDataError, match="invalid JSON"):
        read_batch_file(path, sha256_hex(path.read_bytes()))
    with pytest.raises(BatchDataError, match="unreadable"):
        read_batch_file(tmp_path / "missing.jsonl", "x")
