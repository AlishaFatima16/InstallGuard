import requests

from installguard import ingestor


class Down:
    calls = 0

    def request(self, *args, **kwargs):
        self.calls += 1
        raise requests.ConnectionError


def test_breaker_opens_after_three_failures_and_retries_are_bounded():
    session, state = Down(), {}
    pairs = [(f"p{i}", "1.0") for i in range(10)]
    lines, deferred, is_open = ingestor.lookups(session, "osv", pairs, state, sleep=lambda s: None)
    assert (len(lines), deferred, is_open, session.calls) == (3, 7, True, 9)


def test_fresh_pairs_are_not_fetched_again():
    state = {"osv|a|1.0": {"next": 10**12}}
    assert ingestor.lookups(Down(), "osv", [("a", "1.0")], state)[0] == []


def test_backoff_doubles_and_is_capped():
    assert 810 <= ingestor.retry_delay(1) <= 990
    assert ingestor.retry_delay(20) <= 6 * 3600 * 1.1


def test_staged_batch_keeps_a_marker_until_published(tmp_path):
    for name in ("raw", "pending"):
        (tmp_path / name).mkdir()
    ingestor.stage(tmp_path, "csv", [{"file": "a.csv"}])
    assert len(list((tmp_path / "pending").glob("*.json"))) == 1
