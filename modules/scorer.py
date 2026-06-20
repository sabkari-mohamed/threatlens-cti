"""Explainable, rule-based IOC risk scoring.

The scorer takes the merged enrichment for a *single* IOC and produces a
0-100 risk score, a verdict band, and a list of human-readable ``reasons``.
Every point added is justified by exactly one reason — analyst transparency is
the whole point, so ``reasons`` is always populated when ``score > 0``.
"""

from __future__ import annotations

from typing import Any, Dict, List

# Verdict bands (inclusive lower bounds).
VERDICT_BANDS = [
    (75, "Malicious"),
    (50, "Suspicious"),
    (25, "Low"),
    (0, "Clean"),
]


class RiskScorer:
    """Apply weighted, explainable rules to enrichment data."""

    def __init__(self) -> None:
        # Tunable weights, kept as attributes so they are easy to audit/test.
        self.w_vt_malicious = 40
        self.w_vt_malicious_min = 5
        self.w_vt_some_malicious = 20      # 1-4 malicious engines
        self.w_abuseipdb = 30
        self.w_abuseipdb_min = 75
        self.w_threatfox = 40
        self.w_otx = 15
        self.w_new_domain = 15
        self.w_vt_reputation = 10
        self.w_vt_rep_threshold = -10
        self.w_tor = 10
        self.w_otx_malware = 10
        self.w_urlhaus = 40        # known malware-distribution URL/host
        self.w_malwarebazaar = 50  # sample IS in a malware repo (confirmed bad)

    def score(self, enrichment: Dict[str, Any]) -> Dict[str, Any]:
        """Score one IOC's merged enrichment.

        :param enrichment: a dict keyed by source name (``virustotal``,
            ``abuseipdb``, ``otx``, ``threatfox``, ``passive``) -> source dict.
        :returns: ``{"score": int, "verdict": str, "reasons": [str, ...]}``.
        """
        score = 0
        reasons: List[str] = []

        score, reasons = self._apply_virustotal(enrichment.get("virustotal", {}),
                                                 score, reasons)
        score, reasons = self._apply_abuseipdb(enrichment.get("abuseipdb", {}),
                                               score, reasons)
        score, reasons = self._apply_threatfox(enrichment.get("threatfox", {}),
                                               score, reasons)
        score, reasons = self._apply_otx(enrichment.get("otx", {}),
                                         score, reasons)
        score, reasons = self._apply_passive(enrichment.get("passive", {}),
                                             score, reasons)
        score, reasons = self._apply_urlhaus(enrichment.get("urlhaus", {}),
                                             score, reasons)
        score, reasons = self._apply_malwarebazaar(
            enrichment.get("malwarebazaar", {}), score, reasons)

        score = max(0, min(100, score))
        if not reasons:
            reasons.append("No corroborating threat-intel signals found")

        return {"score": score, "verdict": self.verdict(score), "reasons": reasons}

    # -- per-source rules ----------------------------------------------------
    def _apply_virustotal(self, vt: Dict[str, Any], score: int,
                          reasons: List[str]) -> Any:
        if not vt or not vt.get("available"):
            return score, reasons
        malicious = int(vt.get("malicious", 0) or 0)
        if malicious >= self.w_vt_malicious_min:
            score += self.w_vt_malicious
            reasons.append(
                f"VirusTotal: {malicious} engines flag malicious (>= "
                f"{self.w_vt_malicious_min}) [+{self.w_vt_malicious}]")
        elif malicious > 0:
            score += self.w_vt_some_malicious
            reasons.append(
                f"VirusTotal: {malicious} engine(s) flag malicious "
                f"[+{self.w_vt_some_malicious}]")
        reputation = int(vt.get("reputation", 0) or 0)
        if reputation <= self.w_vt_rep_threshold:
            score += self.w_vt_reputation
            reasons.append(
                f"VirusTotal community reputation strongly negative "
                f"({reputation}) [+{self.w_vt_reputation}]")
        return score, reasons

    def _apply_abuseipdb(self, ab: Dict[str, Any], score: int,
                         reasons: List[str]) -> Any:
        if not ab or not ab.get("available"):
            return score, reasons
        confidence = int(ab.get("abuse_confidence", 0) or 0)
        if confidence >= self.w_abuseipdb_min:
            score += self.w_abuseipdb
            reasons.append(
                f"AbuseIPDB confidence {confidence}% (>= {self.w_abuseipdb_min}%), "
                f"{ab.get('total_reports', 0)} reports [+{self.w_abuseipdb}]")
        if ab.get("is_tor"):
            score += self.w_tor
            reasons.append(f"AbuseIPDB: IP is a known Tor node [+{self.w_tor}]")
        return score, reasons

    def _apply_threatfox(self, tf: Dict[str, Any], score: int,
                         reasons: List[str]) -> Any:
        if not tf or not tf.get("available"):
            return score, reasons
        if tf.get("threatfox_hit"):
            score += self.w_threatfox
            fam = tf.get("malware") or ", ".join(tf.get("malware_families", [])) \
                or "unknown family"
            ttype = tf.get("threat_type") or "known threat"
            reasons.append(
                f"ThreatFox: known {ttype} ({fam}) [+{self.w_threatfox}]")
        return score, reasons

    def _apply_otx(self, otx: Dict[str, Any], score: int,
                   reasons: List[str]) -> Any:
        if not otx or not otx.get("available"):
            return score, reasons
        pulses = int(otx.get("pulse_count", 0) or 0)
        if pulses > 0:
            score += self.w_otx
            reasons.append(
                f"AlienVault OTX: present in {pulses} pulse(s) [+{self.w_otx}]")
        if otx.get("malware_families"):
            score += self.w_otx_malware
            fams = ", ".join(otx["malware_families"][:3])
            reasons.append(
                f"OTX associated malware: {fams} [+{self.w_otx_malware}]")
        return score, reasons

    def _apply_passive(self, pv: Dict[str, Any], score: int,
                       reasons: List[str]) -> Any:
        if not pv or not pv.get("available"):
            return score, reasons
        if pv.get("newly_registered"):
            age = pv.get("domain_age_days")
            score += self.w_new_domain
            reasons.append(
                f"Newly registered domain ({age} days old) [+{self.w_new_domain}]")
        return score, reasons

    def _apply_urlhaus(self, uh: Dict[str, Any], score: int,
                       reasons: List[str]) -> Any:
        if not uh or not uh.get("available"):
            return score, reasons
        if uh.get("urlhaus_hit"):
            score += self.w_urlhaus
            threat = uh.get("threat") or "malware URL"
            sig = uh.get("signature")
            detail = f" ({sig})" if sig else ""
            reasons.append(
                f"URLhaus: known {threat}{detail} [+{self.w_urlhaus}]")
        return score, reasons

    def _apply_malwarebazaar(self, mb: Dict[str, Any], score: int,
                             reasons: List[str]) -> Any:
        if not mb or not mb.get("available"):
            return score, reasons
        if mb.get("malwarebazaar_hit"):
            score += self.w_malwarebazaar
            sig = mb.get("signature") or "unattributed sample"
            reasons.append(
                f"MalwareBazaar: known malware sample ({sig}) "
                f"[+{self.w_malwarebazaar}]")
        return score, reasons

    # -- verdict -------------------------------------------------------------
    @staticmethod
    def verdict(score: int) -> str:
        """Map a 0-100 score to a verdict band."""
        for threshold, label in VERDICT_BANDS:
            if score >= threshold:
                return label
        return "Clean"
