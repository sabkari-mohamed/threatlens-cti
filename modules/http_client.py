"""Shared HTTP client: retries, backoff, per-host rate limiting, and caching.

Every enricher routes its network I/O through :class:`HTTPClient` so the whole
tool gets consistent, ToS-respecting behaviour for free:

* automatic retry with exponential backoff on 429/5xx (honours ``Retry-After``)
* a configurable timeout on every request
* a per-host minimum interval between calls (politeness / rate limiting)
* an optional SQLite response cache so repeat lookups are instant and free

The client returns a small :class:`HTTPResult` value object instead of a raw
``requests.Response`` so callers never have to think about exceptions — a
network failure becomes ``HTTPResult(status=0, error=...)``. This is also what
makes enrichers trivially unit-testable: tests inject a fake client.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter

try:  # urllib3 v1/v2 compatibility for the Retry import
    from urllib3.util.retry import Retry
except Exception:  # pragma: no cover
    from requests.packages.urllib3.util.retry import Retry  # type: ignore

from modules.cache import ResponseCache, make_key

DEFAULT_TIMEOUT = 20
DEFAULT_RATE_INTERVAL = 0.0  # seconds between calls to the same host


@dataclass
class HTTPResult:
    """Outcome of an HTTP call. ``status==0`` means a transport-level failure."""

    status: int
    json: Optional[Any] = None
    text: str = ""
    error: Optional[str] = None
    from_cache: bool = False
    headers: Dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        """True for a 2xx response."""
        return 200 <= self.status < 300


class HTTPClient:
    """A resilient, polite, optionally-cached HTTP client."""

    def __init__(self, timeout: int = DEFAULT_TIMEOUT, retries: int = 2,
                 backoff: float = 0.5, rate_interval: float = DEFAULT_RATE_INTERVAL,
                 cache: Optional[ResponseCache] = None,
                 user_agent: str = "ThreatLens/2.0 (+defensive-cti)") -> None:
        """:param rate_interval: min seconds between calls to the same host."""
        self.timeout = timeout
        self.rate_interval = rate_interval
        self.cache = cache
        self.user_agent = user_agent
        self._host_lock = threading.Lock()
        self._last_call: Dict[str, float] = {}
        self._session = self._build_session(retries, backoff)

    @staticmethod
    def _build_session(retries: int, backoff: float) -> requests.Session:
        """Build a session whose adapter retries idempotent failures."""
        session = requests.Session()
        retry = Retry(
            total=retries,
            connect=retries,
            read=retries,
            backoff_factor=backoff,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset(["GET", "POST"]),
            raise_on_status=False,
            respect_retry_after_header=True,
        )
        adapter = HTTPAdapter(max_retries=retry)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        return session

    def _respect_rate_limit(self, url: str) -> None:
        """Sleep just enough to honour the per-host minimum interval."""
        if self.rate_interval <= 0:
            return
        host = urlparse(url).netloc
        with self._host_lock:
            last = self._last_call.get(host, 0.0)
            wait = self.rate_interval - (time.time() - last)
            if wait > 0:
                time.sleep(wait)
            self._last_call[host] = time.time()

    def request(self, method: str, url: str, *,
                params: Optional[Dict[str, Any]] = None,
                json_body: Optional[Dict[str, Any]] = None,
                data: Optional[Dict[str, Any]] = None,
                headers: Optional[Dict[str, str]] = None,
                use_cache: bool = True) -> HTTPResult:
        """Perform an HTTP request, returning an :class:`HTTPResult`.

        Never raises: transport errors are captured into ``error`` with
        ``status=0``. Successful (and cacheable) responses are stored in the
        cache when one is configured. ``data`` sends a form-encoded body (used
        by the abuse.ch APIs); ``json_body`` sends a JSON body.
        """
        cache_key = make_key(method, url, params, json_body, data)
        if use_cache and self.cache is not None:
            cached = self.cache.get(cache_key)
            if cached is not None:
                status, body = cached
                return HTTPResult(status=status, json=body, from_cache=True)

        self._respect_rate_limit(url)
        req_headers = {"User-Agent": self.user_agent}
        if headers:
            req_headers.update(headers)

        try:
            resp = self._session.request(
                method.upper(), url, params=params, json=json_body, data=data,
                headers=req_headers, timeout=self.timeout)
        except requests.RequestException as exc:
            return HTTPResult(status=0, error=str(exc))

        body: Optional[Any] = None
        try:
            body = resp.json()
        except ValueError:
            body = None

        result = HTTPResult(
            status=resp.status_code, json=body, text=resp.text or "",
            headers=dict(resp.headers))

        # Only cache definitive, useful responses (2xx and 404 "not found").
        if (use_cache and self.cache is not None
                and (result.ok or result.status == 404)):
            self.cache.set(cache_key, result.status, body)
        return result

    def get(self, url: str, **kwargs: Any) -> HTTPResult:
        """Convenience wrapper for ``request('GET', ...)``."""
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> HTTPResult:
        """Convenience wrapper for ``request('POST', ...)``."""
        return self.request("POST", url, **kwargs)


def build_default_client(cache_path: Optional[str] = None, ttl: int = 86400,
                         use_cache: bool = True,
                         rate_interval: float = DEFAULT_RATE_INTERVAL) -> HTTPClient:
    """Factory for the client the CLI uses, wiring up the cache if requested."""
    cache = None
    if use_cache and cache_path:
        cache = ResponseCache(cache_path, ttl=ttl, enabled=True)
    return HTTPClient(cache=cache, rate_interval=rate_interval)
