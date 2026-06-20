"""Tests for the SQLite TTL cache."""

import os
import tempfile
import time

from modules.cache import ResponseCache, make_key


def test_make_key_is_order_independent():
    k1 = make_key("POST", "https://x/", params={"a": 1, "b": 2})
    k2 = make_key("POST", "https://x/", params={"b": 2, "a": 1})
    assert k1 == k2
    # data participates in the key
    assert make_key("POST", "https://x/", data={"q": 1}) != \
        make_key("POST", "https://x/", data={"q": 2})


def test_set_get_roundtrip():
    with tempfile.TemporaryDirectory() as tmp:
        with ResponseCache(os.path.join(tmp, "c.sqlite"), ttl=60) as cache:
            cache.set("k", 200, {"hello": "world"})
            status, body = cache.get("k")
            assert status == 200 and body == {"hello": "world"}


def test_ttl_expiry():
    with tempfile.TemporaryDirectory() as tmp:
        with ResponseCache(os.path.join(tmp, "c.sqlite"), ttl=0) as cache:
            cache.set("k", 200, {"x": 1})
            time.sleep(0.01)
            assert cache.get("k") is None  # already expired


def test_clear():
    with tempfile.TemporaryDirectory() as tmp:
        with ResponseCache(os.path.join(tmp, "c.sqlite"), ttl=60) as cache:
            cache.set("a", 200, {"x": 1})
            cache.set("b", 200, {"y": 2})
            assert cache.clear() == 2
            assert cache.get("a") is None


def test_disabled_cache_is_noop():
    cache = ResponseCache("unused.sqlite", enabled=False)
    cache.set("k", 200, {"x": 1})
    assert cache.get("k") is None
