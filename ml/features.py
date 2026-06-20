"""Feature extraction for the ML risk model.

A single function, :func:`extract_features`, turns an IOC plus its merged
enrichment into a fixed-length numeric vector. The same function is used by
``ml/train.py`` (on synthetic rows) and by ``modules/ml_scorer.py`` (on live
enrichment) so training and inference can never drift apart.
"""

from __future__ import annotations

import math
from typing import Any, Dict, List

# The canonical, ORDERED feature names. Train and inference must agree on this.
FEATURE_NAMES: List[str] = [
    "vt_malicious_count",
    "vt_suspicious_count",
    "vt_total_engines",
    "vt_reputation",
    "abuseipdb_confidence",
    "abuseipdb_reports",
    "otx_pulse_count",
    "threatfox_hit",
    "urlhaus_hit",
    "malwarebazaar_hit",
    "domain_age_days",
    "newly_registered",
    "entropy_of_domain",
    "length_of_domain",
    "has_suspicious_tld",
    "number_of_subdomains",
    "is_ip",
]

# A small set of TLDs over-represented in abuse feeds (illustrative, not exhaustive).
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work",
    "click", "link", "country", "kim", "loan", "men", "rest", "fit",
}


def shannon_entropy(text: str) -> float:
    """Shannon entropy (bits/char) of a string — high for DGA-style names."""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _domain_part(ioc: str, ioc_type: str) -> str:
    """Extract the registrable host string for domain-shaped features."""
    if ioc_type == "url":
        from urllib.parse import urlparse
        host = urlparse(ioc).hostname or ""
        return host
    if ioc_type == "domain":
        return ioc
    return ""


def extract_features(ioc: str, ioc_type: str,
                     enrichment: Dict[str, Any]) -> Dict[str, float]:
    """Extract the ordered numeric feature dict for one IOC.

    :param ioc: the normalized indicator string.
    :param ioc_type: detected type (``domain``/``ipv4``/``url``/hash/...).
    :param enrichment: merged ``{source: data}`` dict (may be partial/empty).
    :returns: ``{feature_name: float}`` covering every name in
        :data:`FEATURE_NAMES`.
    """
    vt = enrichment.get("virustotal", {}) or {}
    ab = enrichment.get("abuseipdb", {}) or {}
    otx = enrichment.get("otx", {}) or {}
    tf = enrichment.get("threatfox", {}) or {}
    uh = enrichment.get("urlhaus", {}) or {}
    mb = enrichment.get("malwarebazaar", {}) or {}
    pv = enrichment.get("passive", {}) or {}

    host = _domain_part(ioc, ioc_type)
    name_no_tld = host.rsplit(".", 1)[0] if "." in host else host
    tld = host.rsplit(".", 1)[-1].lower() if "." in host else ""

    feats: Dict[str, float] = {
        "vt_malicious_count": float(vt.get("malicious", 0) or 0),
        "vt_suspicious_count": float(vt.get("suspicious", 0) or 0),
        "vt_total_engines": float(vt.get("total_engines", 0) or 0),
        "vt_reputation": float(vt.get("reputation", 0) or 0),
        "abuseipdb_confidence": float(ab.get("abuse_confidence", 0) or 0),
        "abuseipdb_reports": float(ab.get("total_reports", 0) or 0),
        "otx_pulse_count": float(otx.get("pulse_count", 0) or 0),
        "threatfox_hit": 1.0 if tf.get("threatfox_hit") else 0.0,
        "urlhaus_hit": 1.0 if uh.get("urlhaus_hit") else 0.0,
        "malwarebazaar_hit": 1.0 if mb.get("malwarebazaar_hit") else 0.0,
        "domain_age_days": float(pv.get("domain_age_days") or 0),
        "newly_registered": 1.0 if pv.get("newly_registered") else 0.0,
        "entropy_of_domain": round(shannon_entropy(name_no_tld), 4),
        "length_of_domain": float(len(host)),
        "has_suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "number_of_subdomains": float(max(0, host.count(".") - 1)) if host else 0.0,
        "is_ip": 1.0 if ioc_type in ("ipv4", "ipv6") else 0.0,
    }
    return feats


def features_to_vector(feats: Dict[str, float]) -> List[float]:
    """Project a feature dict onto the canonical ordered vector."""
    return [float(feats.get(name, 0.0)) for name in FEATURE_NAMES]
