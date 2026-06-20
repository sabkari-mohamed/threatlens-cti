"""Interoperability exporters: STIX 2.1 bundles and MISP events.

These let ThreatLens output feed straight into a TIP/SIEM. We hand-build the
JSON (no heavy ``stix2``/``pymisp`` dependency) so the tool stays lightweight
and the output is fully inspectable. Only IOCs that scored at or above a
threshold are exported by default — analysts don't want benign noise in their
platform.
"""

from __future__ import annotations

import datetime as _dt
import uuid
from typing import Any, Dict, List, Optional

# ATT&CK technique -> MITRE knowledge-base URL for external references.
_ATTACK_URL = "https://attack.mitre.org/techniques/{tid}/"

# IOC type -> STIX pattern fragment builder.
_STIX_PATTERNS = {
    "ipv4": lambda v: f"[ipv4-addr:value = '{v}']",
    "ipv6": lambda v: f"[ipv6-addr:value = '{v}']",
    "domain": lambda v: f"[domain-name:value = '{v}']",
    "url": lambda v: f"[url:value = '{v}']",
    "email": lambda v: f"[email-addr:value = '{v}']",
    "md5": lambda v: f"[file:hashes.'MD5' = '{v}']",
    "sha1": lambda v: f"[file:hashes.'SHA-1' = '{v}']",
    "sha256": lambda v: f"[file:hashes.'SHA-256' = '{v}']",
}

# IOC type -> (MISP attribute type, MISP category).
_MISP_TYPES = {
    "ipv4": ("ip-dst", "Network activity"),
    "ipv6": ("ip-dst", "Network activity"),
    "domain": ("domain", "Network activity"),
    "url": ("url", "Network activity"),
    "email": ("email-src", "Payload delivery"),
    "md5": ("md5", "Payload delivery"),
    "sha1": ("sha1", "Payload delivery"),
    "sha256": ("sha256", "Payload delivery"),
}

# ThreatLens verdict -> MISP threat_level_id (1=High .. 4=Undefined).
_MISP_THREAT_LEVEL = {"Malicious": 1, "Suspicious": 2, "Low": 3, "Clean": 4}


def _now() -> str:
    """Current UTC time as a STIX/MISP-friendly ISO-8601 string."""
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _stix_id(kind: str) -> str:
    """A spec-compliant STIX id, e.g. ``indicator--<uuid4>``."""
    return f"{kind}--{uuid.uuid4()}"


def to_stix_bundle(aggregated: Dict[str, Any],
                   min_score: int = 50) -> Dict[str, Any]:
    """Build a STIX 2.1 bundle of indicators (+ ATT&CK attack-patterns).

    :param aggregated: the run object from :meth:`Aggregator.summarize`.
    :param min_score: only export IOCs scoring at/above this value.
    :returns: a STIX bundle dict ready to ``json.dump``.
    """
    now = _now()
    objects: List[Dict[str, Any]] = []
    attack_seen: Dict[str, str] = {}  # technique_id -> attack-pattern STIX id

    for rec in aggregated.get("iocs", []):
        if rec.get("score", 0) < min_score:
            continue
        pattern_fn = _STIX_PATTERNS.get(rec.get("type"))
        if pattern_fn is None:
            continue

        indicator_id = _stix_id("indicator")
        ext_refs = []
        for tech in rec.get("attack", []):
            tid = tech.get("technique_id")
            if tid:
                ext_refs.append({
                    "source_name": "mitre-attack",
                    "external_id": tid,
                    "url": _ATTACK_URL.format(tid=tid),
                })

        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": now,
            "modified": now,
            "name": f"{rec['verdict']} {rec['type']}: {rec['ioc']}",
            "description": "; ".join(rec.get("reasons", []))[:1000],
            "indicator_types": [_verdict_to_stix_label(rec["verdict"])],
            "pattern": pattern_fn(rec["ioc"]),
            "pattern_type": "stix",
            "valid_from": now,
            "confidence": int(rec.get("score", 0)),
            "external_references": ext_refs,
        })

        # attack-pattern SDOs + relationships for ATT&CK techniques.
        for tech in rec.get("attack", []):
            tid = tech.get("technique_id")
            if not tid:
                continue
            if tid not in attack_seen:
                ap_id = _stix_id("attack-pattern")
                attack_seen[tid] = ap_id
                objects.append({
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": ap_id,
                    "created": now,
                    "modified": now,
                    "name": tech.get("technique_name", tid),
                    "external_references": [{
                        "source_name": "mitre-attack",
                        "external_id": tid,
                        "url": _ATTACK_URL.format(tid=tid),
                    }],
                })
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": _stix_id("relationship"),
                "created": now,
                "modified": now,
                "relationship_type": "indicates",
                "source_ref": indicator_id,
                "target_ref": attack_seen[tid],
            })

    return {
        "type": "bundle",
        "id": _stix_id("bundle"),
        "objects": objects,
    }


def _verdict_to_stix_label(verdict: str) -> str:
    """Map a ThreatLens verdict to a STIX ``indicator_types`` value."""
    return {
        "Malicious": "malicious-activity",
        "Suspicious": "anomalous-activity",
        "Low": "anomalous-activity",
    }.get(verdict, "benign")


def to_misp_event(aggregated: Dict[str, Any],
                  min_score: int = 50,
                  info: Optional[str] = None) -> Dict[str, Any]:
    """Build a MISP event dict (importable via MISP's REST API / UI).

    :param min_score: only export IOCs scoring at/above this value.
    """
    attributes: List[Dict[str, Any]] = []
    worst = "Clean"
    order = ["Clean", "Low", "Suspicious", "Malicious"]

    for rec in aggregated.get("iocs", []):
        if rec.get("score", 0) < min_score:
            continue
        mapping = _MISP_TYPES.get(rec.get("type"))
        if mapping is None:
            continue
        attr_type, category = mapping
        if order.index(rec["verdict"]) > order.index(worst):
            worst = rec["verdict"]
        tags = [{"name": f'threatlens:verdict="{rec["verdict"]}"'}]
        for tech in rec.get("attack", []):
            tags.append({"name": f'mitre-attack:{tech["technique_id"]}'})
        attributes.append({
            "type": attr_type,
            "category": category,
            "value": rec["ioc"],
            "to_ids": rec["verdict"] in ("Malicious", "Suspicious"),
            "comment": (rec["reasons"][0] if rec.get("reasons") else "")[:255],
            "Tag": tags,
        })

    return {
        "Event": {
            "info": info or f"ThreatLens CTI run {aggregated.get('run_date', '')}",
            "date": _dt.date.today().isoformat(),
            "threat_level_id": _MISP_THREAT_LEVEL.get(worst, 4),
            "analysis": 2,  # 2 = completed
            "published": False,
            "Attribute": attributes,
            "Tag": [{"name": "threatlens"}, {"name": "tlp:amber"}],
        }
    }
