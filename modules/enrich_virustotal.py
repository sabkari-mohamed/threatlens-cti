"""VirusTotal v3 enrichment.

Wraps the four relevant v3 endpoints (ip_addresses, domains, urls, files) and
returns a compact, normalized summary. All network I/O goes through the shared
:class:`HTTPClient`, so retries/backoff/caching/rate-limiting are handled
centrally and auth/rate-limit errors are surfaced (never raised).
"""

from __future__ import annotations

import base64
from typing import Any, Dict, List, Optional

from modules.http_client import HTTPClient

VT_BASE = "https://www.virustotal.com/api/v3"


class VirusTotalEnricher:
    """Look up IOCs against the VirusTotal v3 API."""

    source = "virustotal"

    def __init__(self, api_key: Optional[str],
                 client: Optional[HTTPClient] = None) -> None:
        """:param api_key: VT API key. If falsy, every lookup returns a skip."""
        self.api_key = api_key
        self.client = client or HTTPClient()

    @property
    def enabled(self) -> bool:
        """Whether a usable API key is present."""
        return bool(self.api_key)

    def _headers(self) -> Dict[str, str]:
        return {"x-apikey": self.api_key or "", "Accept": "application/json"}

    @staticmethod
    def _url_id(url: str) -> str:
        """VT v3 identifies a URL by its unpadded base64 (no ``=``)."""
        return base64.urlsafe_b64encode(url.encode()).decode().strip("=")

    def _endpoint(self, ioc: str, ioc_type: str) -> Optional[str]:
        """Map an IOC type to the correct VT v3 collection path."""
        if ioc_type in ("ipv4", "ipv6"):
            return f"{VT_BASE}/ip_addresses/{ioc}"
        if ioc_type == "domain":
            return f"{VT_BASE}/domains/{ioc}"
        if ioc_type == "url":
            return f"{VT_BASE}/urls/{self._url_id(ioc)}"
        if ioc_type in ("md5", "sha1", "sha256"):
            return f"{VT_BASE}/files/{ioc}"
        return None

    def lookup(self, ioc: str, ioc_type: str) -> Dict[str, Any]:
        """Enrich a single IOC.

        :returns: A dict with keys ``source``, ``available`` (bool), and on
            success: ``malicious``, ``suspicious``, ``harmless``,
            ``undetected``, ``total_engines``, ``reputation``, ``categories``,
            ``last_analysis_date``, ``top_vendors`` (list of vendor verdicts).
            On failure: ``error`` plus ``available=False``.
        """
        if not self.enabled:
            return {"source": self.source, "available": False, "skipped": True,
                    "reason": "no API key"}

        endpoint = self._endpoint(ioc, ioc_type)
        if endpoint is None:
            return {"source": self.source, "available": False,
                    "reason": f"unsupported type: {ioc_type}"}

        res = self.client.get(endpoint, headers=self._headers())

        if res.status == 0:
            return {"source": self.source, "available": False, "error": res.error}
        if res.status == 401:
            return {"source": self.source, "available": False,
                    "error": "401 unauthorized (check VT API key)"}
        if res.status == 404:
            return {"source": self.source, "available": True, "found": False,
                    "malicious": 0, "suspicious": 0, "total_engines": 0,
                    "reputation": 0, "categories": [], "top_vendors": [],
                    "note": "not found in VT"}
        if res.status == 429:
            return {"source": self.source, "available": False,
                    "error": "429 rate limited (VT quota exhausted)"}
        if not res.ok:
            return {"source": self.source, "available": False,
                    "error": f"HTTP {res.status}"}
        if not isinstance(res.json, dict):
            return {"source": self.source, "available": False,
                    "error": "invalid JSON from VT"}

        attrs = res.json.get("data", {}).get("attributes", {})
        return self._summarize(attrs)

    def _summarize(self, attrs: Dict[str, Any]) -> Dict[str, Any]:
        """Reduce a VT attributes blob to the fields we score on."""
        stats = attrs.get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        total = malicious + suspicious + harmless + undetected

        categories: List[str] = []
        cat_field = attrs.get("categories")
        if isinstance(cat_field, dict):
            categories = sorted(set(cat_field.values()))

        top_vendors = self._top_vendors(attrs.get("last_analysis_results", {}) or {})

        return {
            "source": self.source,
            "available": True,
            "found": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total_engines": total,
            "reputation": int(attrs.get("reputation", 0) or 0),
            "categories": categories,
            "last_analysis_date": attrs.get("last_analysis_date"),
            "top_vendors": top_vendors,
        }

    @staticmethod
    def _top_vendors(results: Dict[str, Any], limit: int = 5) -> List[Dict[str, str]]:
        """Pick up to ``limit`` vendors that flagged the IOC malicious/suspicious."""
        hits: List[Dict[str, str]] = []
        for vendor, res in results.items():
            category = (res or {}).get("category")
            if category in ("malicious", "suspicious"):
                hits.append({
                    "vendor": vendor,
                    "category": category,
                    "result": (res or {}).get("result") or category,
                })
            if len(hits) >= limit:
                break
        return hits
