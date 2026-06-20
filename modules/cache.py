"""Tiny thread-safe SQLite TTL cache for enrichment responses.

Caching enrichment results means repeated runs (and the test-suite) don't
re-hit rate-limited APIs. The cache is keyed by an opaque request signature
and stores the HTTP status + JSON body with a creation timestamp; entries older
than the TTL are treated as misses.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, Optional, Tuple

DEFAULT_TTL = 24 * 3600  # 24h


def make_key(method: str, url: str, params: Optional[Dict[str, Any]] = None,
             body: Optional[Dict[str, Any]] = None,
             data: Optional[Dict[str, Any]] = None) -> str:
    """Build a stable cache key from a request's shape.

    The key is order-independent for params/body/data so equivalent requests
    hit the same entry. API keys passed via headers are deliberately *not* part
    of the key, so a cached lookup is reused regardless of which key fetched it.
    """
    payload = {
        "method": method.upper(),
        "url": url,
        "params": params or {},
        "body": body or {},
        "data": data or {},
    }
    blob = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class ResponseCache:
    """A minimal, thread-safe SQLite cache with per-entry TTL."""

    def __init__(self, path: str, ttl: int = DEFAULT_TTL,
                 enabled: bool = True) -> None:
        """:param path: sqlite file path. :param ttl: seconds before expiry."""
        self.path = path
        self.ttl = ttl
        self.enabled = enabled
        self._lock = threading.Lock()
        self._conn: Optional[sqlite3.Connection] = None
        if self.enabled:
            self._connect()

    def _connect(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS cache ("
            "key TEXT PRIMARY KEY, status INTEGER, body TEXT, created REAL)")
        self._conn.commit()

    def get(self, key: str) -> Optional[Tuple[int, Any]]:
        """Return ``(status, json_body)`` for a live entry, else ``None``."""
        if not self.enabled or self._conn is None:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT status, body, created FROM cache WHERE key = ?",
                (key,)).fetchone()
        if not row:
            return None
        status, body, created = row
        if (time.time() - created) > self.ttl:
            return None
        try:
            return int(status), json.loads(body) if body else None
        except (ValueError, TypeError):
            return None

    def set(self, key: str, status: int, body: Any) -> None:
        """Store/replace an entry."""
        if not self.enabled or self._conn is None:
            return
        try:
            serialized = json.dumps(body, default=str) if body is not None else ""
        except (TypeError, ValueError):
            return
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO cache (key, status, body, created) "
                "VALUES (?, ?, ?, ?)", (key, int(status), serialized, time.time()))
            self._conn.commit()

    def clear(self) -> int:
        """Delete all entries; return the number removed."""
        if not self.enabled or self._conn is None:
            return 0
        with self._lock:
            cur = self._conn.execute("DELETE FROM cache")
            self._conn.commit()
            return cur.rowcount

    def close(self) -> None:
        """Close the underlying connection."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> "ResponseCache":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
