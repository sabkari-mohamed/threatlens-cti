"""Tests for the shared HTTP client: result object, caching, error capture."""

import os
import tempfile

from modules.cache import ResponseCache
from modules.http_client import HTTPClient, HTTPResult


class _FakeResponse:
    """Minimal stand-in for a requests.Response."""

    def __init__(self, status, payload, text=""):
        self.status_code = status
        self._payload = payload
        self.text = text
        self.headers = {"X-Test": "1"}

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


def _client_with_fake(monkeypatch, response, counter):
    client = HTTPClient()

    def fake_request(method, url, **kwargs):
        counter.append((method, url, kwargs))
        return response

    monkeypatch.setattr(client._session, "request", fake_request)
    return client


def test_result_ok_property():
    assert HTTPResult(status=200).ok is True
    assert HTTPResult(status=404).ok is False
    assert HTTPResult(status=0, error="x").ok is False


def test_get_parses_json(monkeypatch):
    calls = []
    client = _client_with_fake(monkeypatch, _FakeResponse(200, {"a": 1}), calls)
    res = client.get("https://example.com/api")
    assert res.ok and res.json == {"a": 1} and res.status == 200
    assert calls[0][0] == "GET"


def test_transport_error_becomes_status_zero(monkeypatch):
    import requests
    client = HTTPClient()

    def boom(*a, **k):
        raise requests.RequestException("dns fail")

    monkeypatch.setattr(client._session, "request", boom)
    res = client.get("https://example.com")
    assert res.status == 0 and "dns fail" in res.error


def test_cache_hit_skips_second_request(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        with ResponseCache(os.path.join(tmp, "c.sqlite"), ttl=60) as cache:
            client = HTTPClient(cache=cache)
            calls = []
            monkeypatch.setattr(client._session, "request",
                                lambda *a, **k: (calls.append(1) or _FakeResponse(200, {"x": 1})))
            first = client.get("https://example.com/a")
            second = client.get("https://example.com/a")
            assert first.json == {"x": 1}
            assert second.from_cache is True and second.json == {"x": 1}
            assert len(calls) == 1  # network hit only once


def test_post_form_data_passed_through(monkeypatch):
    calls = []
    client = _client_with_fake(monkeypatch, _FakeResponse(200, {"ok": 1}), calls)
    client.post("https://abuse.ch/", data={"query": "x"}, use_cache=False)
    assert calls[0][2]["data"] == {"query": "x"}


def test_non_json_response_is_none(monkeypatch):
    calls = []
    client = _client_with_fake(monkeypatch, _FakeResponse(200, None, text="<html>"), calls)
    res = client.get("https://example.com", use_cache=False)
    assert res.json is None and res.text == "<html>"
