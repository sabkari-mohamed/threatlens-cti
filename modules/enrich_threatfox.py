"""abuse.ch ThreatFox enrichment (no API key required).

ThreatFox maps IOCs (hashes, C2 IPs/domains/URLs) to malware families and
threat types. Great corroborating signal for "known bad" verdicts. Network I/O
is routed through the shared :class:`HTTPClient`.

.. note::
   abuse.ch added an optional ``Auth-Key`` header for ThreatFox. This client
   works key-less and attaches a key if one is provided, degrading gracefully.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from modules.http_client import HTTPClient

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"


class ThreatFoxEnricher:
    """Query abuse.ch ThreatFox for malware/threat attribution of an IOC."""

    source = "threatfox"

    def __init__(self, api_key: Optional[str] = None,
                 client: Optional[HTTPClient] = None) -> None:
        """:param api_key: Optional abuse.ch Auth-Key. Works without one."""
        self.api_key = api_key
        self.client = client or HTTPClient()

    @property
    def enabled(self) -> bool:
        """ThreatFox needs no key, so it is always enabled."""
        return True

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Auth-Key"] = self.api_key
        return headers

    def lookup(self, ioc: str, ioc_type: str = "") -> Dict[str, Any]:
        """Search ThreatFox for an indicator.

        :returns: dict with ``threatfox_hit`` (bool), ``malware``,
            ``threat_type``, ``confidence``, ``malware_families``,
            ``references`` plus the common ``source``/``available`` keys.
        """
        payload = {"query": "search_ioc", "search_term": ioc}
        res = self.client.post(THREATFOX_URL, json_body=payload,
                               headers=self._headers())

        if res.status == 0:
            return {"source": self.source, "available": False, "error": res.error}
        if res.status == 429:
            return {"source": self.source, "available": False,
                    "error": "429 rate limited (ThreatFox)"}
        if not res.ok:
            return {"source": self.source, "available": False,
                    "error": f"HTTP {res.status}"}
        if not isinstance(res.json, dict):
            return {"source": self.source, "available": False,
                    "error": "invalid JSON from ThreatFox"}

        status = res.json.get("query_status")
        if status == "no_result":
            return {"source": self.source, "available": True,
                    "threatfox_hit": False, "found": False,
                    "malware_families": [], "references": []}
        if status != "ok":
            return {"source": self.source, "available": True,
                    "threatfox_hit": False, "found": False,
                    "note": f"query_status={status}",
                    "malware_families": [], "references": []}

        return self._summarize(res.json.get("data", []) or [])

    @staticmethod
    def _summarize(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Reduce ThreatFox result rows to scoring-relevant fields."""
        if not rows:
            return {"source": "threatfox", "available": True,
                    "threatfox_hit": False, "found": False,
                    "malware_families": [], "references": []}

        first = rows[0]
        families: List[str] = []
        threat_types: List[str] = []
        references: List[str] = []
        confidences: List[int] = []
        for row in rows:
            fam = row.get("malware_printable") or row.get("malware")
            if fam:
                families.append(fam)
            tt = row.get("threat_type")
            if tt:
                threat_types.append(tt)
            ref = row.get("reference")
            if ref:
                references.append(ref)
            conf = row.get("confidence_level")
            if conf is not None:
                try:
                    confidences.append(int(conf))
                except (TypeError, ValueError):
                    pass

        return {
            "source": "threatfox",
            "available": True,
            "threatfox_hit": True,
            "found": True,
            "malware": first.get("malware_printable") or first.get("malware"),
            "threat_type": first.get("threat_type"),
            "confidence": max(confidences) if confidences else None,
            "malware_families": sorted(set(families)),
            "threat_types": sorted(set(threat_types)),
            "references": references[:5],
        }
