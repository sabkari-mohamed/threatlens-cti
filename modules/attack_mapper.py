"""Map enrichment signals to MITRE ATT&CK techniques.

This is a small, curated mapping — not exhaustive — designed to give an analyst
a fast "what is this likely used for" pointer. Each mapped technique carries a
``why`` so the link is auditable.
"""

from __future__ import annotations

from typing import Any, Dict, List

# ThreatFox threat_type / malware behavior -> ATT&CK technique.
_THREATFOX_MAP = {
    "botnet_cc": ("T1071", "Application Layer Protocol (C2)"),
    "c2": ("T1071", "Application Layer Protocol (C2)"),
    "payload_delivery": ("T1105", "Ingress Tool Transfer"),
    "payload": ("T1105", "Ingress Tool Transfer"),
    "malware_download": ("T1105", "Ingress Tool Transfer"),
}

# Substring match against VT/OTX categories & tags -> ATT&CK technique.
_KEYWORD_MAP = [
    ("phishing", ("T1566", "Phishing")),
    ("phish", ("T1566", "Phishing")),
    ("malware", ("T1204", "User Execution")),
    ("trojan", ("T1204", "User Execution")),
    ("ransomware", ("T1486", "Data Encrypted for Impact")),
    ("botnet", ("T1071", "Application Layer Protocol (C2)")),
    ("command and control", ("T1071", "Application Layer Protocol (C2)")),
    ("c2", ("T1071", "Application Layer Protocol (C2)")),
    ("cryptomining", ("T1496", "Resource Hijacking")),
    ("miner", ("T1496", "Resource Hijacking")),
    ("scanner", ("T1595", "Active Scanning")),
    ("bruteforce", ("T1110", "Brute Force")),
    ("brute force", ("T1110", "Brute Force")),
    ("exploit", ("T1190", "Exploit Public-Facing Application")),
    ("spam", ("T1566", "Phishing")),
]


class AttackMapper:
    """Translate enrichment findings into MITRE ATT&CK techniques."""

    def map(self, enrichment: Dict[str, Any]) -> List[Dict[str, str]]:
        """Return a deduplicated list of mapped ATT&CK techniques.

        :param enrichment: merged ``{source: data}`` dict for one IOC.
        :returns: ``[{"technique_id", "technique_name", "why"}, ...]``.
        """
        found: Dict[str, Dict[str, str]] = {}

        self._from_threatfox(enrichment.get("threatfox", {}) or {}, found)
        self._from_keywords(enrichment, found)
        self._from_passive(enrichment.get("passive", {}) or {}, found)
        self._from_urlhaus(enrichment.get("urlhaus", {}) or {}, found)

        return list(found.values())

    def _add(self, found: Dict[str, Dict[str, str]], tid: str, name: str,
             why: str) -> None:
        """Insert a technique, keeping the first ``why`` seen for each id."""
        if tid not in found:
            found[tid] = {"technique_id": tid, "technique_name": name, "why": why}

    def _from_threatfox(self, tf: Dict[str, Any],
                        found: Dict[str, Dict[str, str]]) -> None:
        if not tf.get("threatfox_hit"):
            return
        threat_types = tf.get("threat_types") or []
        if tf.get("threat_type"):
            threat_types = list(set(threat_types + [tf["threat_type"]]))
        for tt in threat_types:
            mapped = _THREATFOX_MAP.get(str(tt).lower())
            if mapped:
                tid, name = mapped
                self._add(found, tid, name,
                          f"ThreatFox threat_type '{tt}' -> {name}")

    def _from_keywords(self, enrichment: Dict[str, Any],
                       found: Dict[str, Dict[str, str]]) -> None:
        haystack: List[str] = []
        vt = enrichment.get("virustotal", {}) or {}
        haystack += [str(c).lower() for c in vt.get("categories", [])]
        otx = enrichment.get("otx", {}) or {}
        haystack += [str(t).lower() for t in otx.get("tags", [])]
        haystack += [str(f).lower() for f in otx.get("malware_families", [])]
        tf = enrichment.get("threatfox", {}) or {}
        haystack += [str(f).lower() for f in tf.get("malware_families", [])]
        uh = enrichment.get("urlhaus", {}) or {}
        haystack += [str(t).lower() for t in uh.get("tags", [])]
        if uh.get("signature"):
            haystack.append(str(uh["signature"]).lower())
        mb = enrichment.get("malwarebazaar", {}) or {}
        haystack += [str(t).lower() for t in mb.get("tags", [])]
        if mb.get("signature"):
            haystack.append(str(mb["signature"]).lower())

        for token in haystack:
            for needle, (tid, name) in _KEYWORD_MAP:
                if needle in token:
                    self._add(found, tid, name,
                              f"Enrichment signal '{token}' matched '{needle}' -> {name}")

    def _from_passive(self, pv: Dict[str, Any],
                      found: Dict[str, Dict[str, str]]) -> None:
        # Newly registered domains are commonly staged for phishing.
        if pv.get("newly_registered"):
            self._add(found, "T1566", "Phishing",
                      "Newly registered domain commonly staged for phishing")

    def _from_urlhaus(self, uh: Dict[str, Any],
                      found: Dict[str, Dict[str, str]]) -> None:
        # A live malware-distribution URL implies tool transfer to the victim.
        if uh.get("urlhaus_hit"):
            self._add(found, "T1105", "Ingress Tool Transfer",
                      "URLhaus tracks this as a malware-distribution URL/host")
