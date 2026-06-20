"""AlienVault OTX (Open Threat Exchange) enrichment.

Pulls the ``general`` section for an indicator to count related pulses and
extract pulse names, malware families, and adversary/tag context. Network I/O
is routed through the shared :class:`HTTPClient`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from modules.http_client import HTTPClient

OTX_BASE = "https://otx.alienvault.com/api/v1/indicators"


class OTXEnricher:
    """Query AlienVault OTX for pulses related to an indicator."""

    source = "otx"

    def __init__(self, api_key: Optional[str],
                 client: Optional[HTTPClient] = None) -> None:
        """:param api_key: OTX key. If falsy, lookups return a skip."""
        self.api_key = api_key
        self.client = client or HTTPClient()

    @property
    def enabled(self) -> bool:
        """Whether a usable API key is present."""
        return bool(self.api_key)

    def _section_path(self, ioc: str, ioc_type: str) -> Optional[str]:
        """Map an IOC type to its OTX indicator section path."""
        if ioc_type == "ipv4":
            return f"{OTX_BASE}/IPv4/{ioc}/general"
        if ioc_type == "ipv6":
            return f"{OTX_BASE}/IPv6/{ioc}/general"
        if ioc_type == "domain":
            return f"{OTX_BASE}/domain/{ioc}/general"
        if ioc_type == "url":
            return f"{OTX_BASE}/url/{ioc}/general"
        if ioc_type in ("md5", "sha1", "sha256"):
            return f"{OTX_BASE}/file/{ioc}/general"
        return None

    def lookup(self, ioc: str, ioc_type: str) -> Dict[str, Any]:
        """Enrich a single IOC with OTX pulse context.

        :returns: dict with ``pulse_count``, ``pulse_names``,
            ``malware_families``, ``adversaries``, ``tags`` plus the common
            ``source``/``available`` keys.
        """
        if not self.enabled:
            return {"source": self.source, "available": False, "skipped": True,
                    "reason": "no API key"}

        path = self._section_path(ioc, ioc_type)
        if path is None:
            return {"source": self.source, "available": False,
                    "reason": f"unsupported type: {ioc_type}"}

        res = self.client.get(path, headers={"X-OTX-API-KEY": self.api_key or ""})

        if res.status == 0:
            return {"source": self.source, "available": False, "error": res.error}
        if res.status in (401, 403):
            return {"source": self.source, "available": False,
                    "error": f"{res.status} unauthorized (check OTX key)"}
        if res.status == 404:
            return {"source": self.source, "available": True, "found": False,
                    "pulse_count": 0, "pulse_names": [], "malware_families": [],
                    "adversaries": [], "tags": [], "note": "not found in OTX"}
        if res.status == 429:
            return {"source": self.source, "available": False,
                    "error": "429 rate limited (OTX quota)"}
        if not res.ok:
            return {"source": self.source, "available": False,
                    "error": f"HTTP {res.status}"}
        if not isinstance(res.json, dict):
            return {"source": self.source, "available": False,
                    "error": "invalid JSON from OTX"}

        return self._summarize(res.json)

    @staticmethod
    def _summarize(data: Dict[str, Any]) -> Dict[str, Any]:
        """Reduce an OTX ``general`` payload to the fields we score on."""
        pulse_info = data.get("pulse_info", {}) or {}
        pulses = pulse_info.get("pulses", []) or []

        pulse_names: List[str] = []
        adversaries: List[str] = []
        tags: List[str] = []
        for pulse in pulses:
            name = pulse.get("name")
            if name:
                pulse_names.append(name)
            adv = pulse.get("adversary")
            if adv:
                adversaries.append(adv)
            for tag in pulse.get("tags", []) or []:
                tags.append(tag)

        related = pulse_info.get("related", {}) or {}
        families: List[str] = []
        for bucket in related.values():
            if isinstance(bucket, dict):
                for fam in bucket.get("malware_families", []) or []:
                    families.append(fam)

        return {
            "source": "otx",
            "available": True,
            "found": bool(pulses),
            "pulse_count": int(pulse_info.get("count", len(pulses)) or 0),
            "pulse_names": pulse_names[:10],
            "malware_families": sorted(set(families))[:10],
            "adversaries": sorted(set(a for a in adversaries if a))[:10],
            "tags": sorted(set(tags))[:15],
        }
