"""abuse.ch URLhaus enrichment (no API key required by default).

URLhaus tracks malware-distribution URLs. It answers three indicator shapes:
URLs (is this URL known-malicious?), hosts (domain/IP — how many malicious URLs
are hosted here?), and payload hashes (what does this file distribute?).
Network I/O is routed through the shared :class:`HTTPClient`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from modules.http_client import HTTPClient

URLHAUS_BASE = "https://urlhaus-api.abuse.ch/v1"


class URLhausEnricher:
    """Query abuse.ch URLhaus for malware-URL context."""

    source = "urlhaus"

    def __init__(self, api_key: Optional[str] = None,
                 client: Optional[HTTPClient] = None) -> None:
        """:param api_key: optional abuse.ch Auth-Key (higher rate limits)."""
        self.api_key = api_key
        self.client = client or HTTPClient()

    @property
    def enabled(self) -> bool:
        """URLhaus works key-less, so it is always enabled."""
        return True

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Auth-Key"] = self.api_key
        return headers

    def _request(self, ioc: str, ioc_type: str):
        """Pick the right URLhaus endpoint + form field for this IOC type."""
        if ioc_type == "url":
            return f"{URLHAUS_BASE}/url/", {"url": ioc}
        if ioc_type in ("domain", "ipv4", "ipv6"):
            return f"{URLHAUS_BASE}/host/", {"host": ioc}
        if ioc_type == "sha256":
            return f"{URLHAUS_BASE}/payload/", {"sha256_hash": ioc}
        if ioc_type == "md5":
            return f"{URLHAUS_BASE}/payload/", {"md5_hash": ioc}
        return None, None

    def lookup(self, ioc: str, ioc_type: str) -> Dict[str, Any]:
        """Enrich an IOC with URLhaus data.

        :returns: dict with ``urlhaus_hit`` (bool), ``threat``, ``tags``,
            ``signature`` (malware family), ``url_count`` and ``references``,
            plus the common ``source``/``available`` keys.
        """
        endpoint, form = self._request(ioc, ioc_type)
        if endpoint is None:
            return {"source": self.source, "available": False,
                    "reason": f"unsupported type: {ioc_type}"}

        res = self.client.post(endpoint, data=form, headers=self._headers())
        if res.status == 0:
            return {"source": self.source, "available": False, "error": res.error}
        if res.status == 401:
            return {"source": self.source, "available": False,
                    "error": "401 (URLhaus now requires an Auth-Key)"}
        if res.status == 429:
            return {"source": self.source, "available": False,
                    "error": "429 rate limited (URLhaus)"}
        if not res.ok or not isinstance(res.json, dict):
            return {"source": self.source, "available": False,
                    "error": f"HTTP {res.status}"}

        body = res.json
        status = body.get("query_status")
        if status in ("no_results", "no_result"):
            return {"source": self.source, "available": True,
                    "urlhaus_hit": False, "found": False, "tags": [],
                    "references": []}
        if status != "ok":
            return {"source": self.source, "available": True,
                    "urlhaus_hit": False, "found": False,
                    "note": f"query_status={status}", "tags": [],
                    "references": []}

        return self._summarize(body)

    @staticmethod
    def _summarize(body: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize a URLhaus url/host/payload payload."""
        urls = body.get("urls", []) or []
        tags = body.get("tags") or []
        # Payload responses carry the malware family under ``signature``.
        signature = body.get("signature")
        if not signature and urls:
            for u in urls:
                if u.get("tags"):
                    tags = list(set((tags or []) + u["tags"]))

        references: List[str] = []
        if body.get("urlhaus_reference"):
            references.append(body["urlhaus_reference"])
        for u in urls[:5]:
            if u.get("urlhaus_reference"):
                references.append(u["urlhaus_reference"])

        return {
            "source": "urlhaus",
            "available": True,
            "urlhaus_hit": True,
            "found": True,
            "threat": body.get("threat") or (urls[0].get("threat") if urls else None),
            "url_status": body.get("url_status"),
            "signature": signature,
            "tags": sorted(set(t for t in (tags or []) if t)),
            "url_count": len(urls) if urls else (1 if body.get("url") else 0),
            "references": references[:5],
        }
