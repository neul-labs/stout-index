"""Tests for OSV query failure handling in sync_vulns.py (#10)."""

import asyncio

import aiohttp
import pytest

import sync_vulns
from sync_vulns import OsvQueryError, query_osv


class FakeResponse:
    def __init__(self, status, payload=None, headers=None):
        self.status = status
        self._payload = payload or {}
        self.headers = headers or {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def json(self):
        return self._payload


class FakeSession:
    """Returns queued responses (or raises queued exceptions) per post."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    def post(self, url, json=None):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    delays = []

    async def fake_sleep(delay):
        delays.append(delay)

    monkeypatch.setattr(sync_vulns.asyncio, "sleep", fake_sleep)
    return delays


def run(session):
    return asyncio.run(query_osv(session, "PyPI", "requests", asyncio.Semaphore(1)))


def test_empty_result_is_not_an_error():
    session = FakeSession([FakeResponse(200, {})])
    assert run(session) == []
    assert session.calls == 1


def test_transient_500_is_retried_then_succeeds(no_sleep):
    vulns = [{"id": "GHSA-xxxx"}]
    session = FakeSession([FakeResponse(500), FakeResponse(200, {"vulns": vulns})])
    assert run(session) == vulns
    assert session.calls == 2
    assert no_sleep == [1]


def test_429_honours_retry_after(no_sleep):
    session = FakeSession([
        FakeResponse(429, headers={"Retry-After": "7"}),
        FakeResponse(200, {"vulns": []}),
    ])
    assert run(session) == []
    assert no_sleep == [7.0]


def test_persistent_500_raises_instead_of_returning_empty():
    session = FakeSession([FakeResponse(500)] * sync_vulns.OSV_MAX_ATTEMPTS)
    with pytest.raises(OsvQueryError, match="PyPI/requests"):
        run(session)
    assert session.calls == sync_vulns.OSV_MAX_ATTEMPTS


def test_network_error_raises_instead_of_returning_empty():
    session = FakeSession([aiohttp.ClientError("boom")] * sync_vulns.OSV_MAX_ATTEMPTS)
    with pytest.raises(OsvQueryError, match="boom"):
        run(session)


@pytest.mark.parametrize("status", [400, 404])
def test_permanent_4xx_is_not_retried(status, no_sleep):
    session = FakeSession([FakeResponse(status)])
    with pytest.raises(OsvQueryError, match=f"OSV returned {status}"):
        run(session)
    assert session.calls == 1
    assert no_sleep == []


def test_timeout_is_retried_then_succeeds(no_sleep):
    session = FakeSession([TimeoutError(), FakeResponse(200, {"vulns": []})])
    assert run(session) == []
    assert session.calls == 2
    assert no_sleep == [1]


def test_persistent_timeout_raises_instead_of_returning_empty():
    session = FakeSession([TimeoutError()] * sync_vulns.OSV_MAX_ATTEMPTS)
    with pytest.raises(OsvQueryError, match="TimeoutError"):
        run(session)
    assert session.calls == sync_vulns.OSV_MAX_ATTEMPTS

