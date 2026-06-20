"""Test doubles for offline, network-free enricher tests.

``FakeHTTPClient`` mimics the surface of :class:`modules.http_client.HTTPClient`
that enrichers rely on (``get``/``post`` returning an ``HTTPResult``), so every
enricher's response-parsing logic can be exercised without touching the network.
"""

from __future__ import annotations

from typing import Any, Callable, List, Optional

from modules.http_client import HTTPResult


class FakeHTTPClient:
    """A drop-in HTTPClient that returns canned results and records calls."""

    def __init__(self, result: Optional[HTTPResult] = None,
                 handler: Optional[Callable[..., HTTPResult]] = None) -> None:
        """:param result: a single result to return for every call.
        :param handler: ``fn(url, **kwargs) -> HTTPResult`` for per-call logic.
        """
        self.result = result
        self.handler = handler
        self.calls: List[dict] = []

    def _respond(self, method: str, url: str, kwargs: dict) -> HTTPResult:
        self.calls.append({"method": method, "url": url, **kwargs})
        if self.handler is not None:
            return self.handler(url, **kwargs)
        assert self.result is not None, "FakeHTTPClient needs result or handler"
        return self.result

    def get(self, url: str, **kwargs: Any) -> HTTPResult:
        return self._respond("GET", url, kwargs)

    def post(self, url: str, **kwargs: Any) -> HTTPResult:
        return self._respond("POST", url, kwargs)


def ok(json_body: Any, status: int = 200) -> HTTPResult:
    """Build a successful HTTPResult."""
    return HTTPResult(status=status, json=json_body)


def err(status: int = 0, error: str = "boom") -> HTTPResult:
    """Build a failed/transport-error HTTPResult."""
    return HTTPResult(status=status, error=error)
