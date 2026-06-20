"""AbuseIPDB IP reputation enrichment.

Only meaningful for IP indicators; all other types are skipped cleanly. Network
I/O is routed through the shared :class:`HTTPClient`.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from modules.http_client import HTTPClient

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBEnricher:
    """Query AbuseIPDB for an IP's abuse confidence and report history."""

    source = "abuseipdb"

    def __init__(self, api_key: Optional[str],
                 client: Optional[HTTPClient] = None) -> None:
        """:param api_key: AbuseIPDB key. If falsy, lookups return a skip."""
        self.api_key = api_key
        self.client = client or HTTPClient()

    @property
    def enabled(self) -> bool:
        """Whether a usable API key is present."""
        return bool(self.api_key)

    def lookup(self, ioc: str, ioc_type: str = "ipv4") -> Dict[str, Any]:
        """Enrich a single IP.

        :returns: dict with ``abuse_confidence``, ``total_reports``,
            ``country``, ``isp``, ``usage_type``, ``last_reported``, plus the
            common ``source``/``available`` keys. Non-IP types are skipped.
        """
        if ioc_type not in ("ipv4", "ipv6"):
            return {"source": self.source, "available": False,
                    "reason": f"AbuseIPDB only supports IPs (got {ioc_type})"}
        if not self.enabled:
            return {"source": self.source, "available": False, "skipped": True,
                    "reason": "no API key"}

        headers = {"Key": self.api_key or "", "Accept": "application/json"}
        params = {"ipAddress": ioc, "maxAgeInDays": "90", "verbose": ""}
        res = self.client.get(ABUSEIPDB_URL, headers=headers, params=params)

        if res.status == 0:
            return {"source": self.source, "available": False, "error": res.error}
        if res.status == 401:
            return {"source": self.source, "available": False,
                    "error": "401 unauthorized (check AbuseIPDB key)"}
        if res.status == 422:
            return {"source": self.source, "available": False,
                    "error": "422 invalid IP for AbuseIPDB"}
        if res.status == 429:
            return {"source": self.source, "available": False,
                    "error": "429 rate limited (AbuseIPDB quota)"}
        if not res.ok:
            return {"source": self.source, "available": False,
                    "error": f"HTTP {res.status}"}
        if not isinstance(res.json, dict):
            return {"source": self.source, "available": False,
                    "error": "invalid JSON from AbuseIPDB"}

        data = res.json.get("data", {})
        return {
            "source": self.source,
            "available": True,
            "found": True,
            "abuse_confidence": int(data.get("abuseConfidenceScore", 0) or 0),
            "total_reports": int(data.get("totalReports", 0) or 0),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "usage_type": data.get("usageType"),
            "domain": data.get("domain"),
            "is_tor": bool(data.get("isTor", False)),
            "last_reported": data.get("lastReportedAt"),
        }
