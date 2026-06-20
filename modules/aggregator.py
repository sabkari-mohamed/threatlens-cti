"""Merge per-source enrichment + scores + ATT&CK into one structured record.

The aggregator is the single source of truth for the report layer: it produces
one record per IOC and a run-level summary with verdict counts and top threats.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any, Dict, List


class Aggregator:
    """Combine enrichment, scoring, ML, and ATT&CK into a run object."""

    def build_record(self, ioc: str, ioc_type: str, enrichment: Dict[str, Any],
                     score: Dict[str, Any], attack: List[Dict[str, str]],
                     ml: Dict[str, Any] = None) -> Dict[str, Any]:
        """Assemble one IOC's full record.

        :param ioc: normalized indicator.
        :param ioc_type: detected type.
        :param enrichment: merged ``{source: data}`` dict.
        :param score: output of :meth:`RiskScorer.score`.
        :param attack: output of :meth:`AttackMapper.map`.
        :param ml: optional output of :meth:`MLScorer.score`.
        """
        return {
            "ioc": ioc,
            "type": ioc_type,
            "score": score.get("score", 0),
            "verdict": score.get("verdict", "Clean"),
            "reasons": score.get("reasons", []),
            "sources_hit": self._sources_hit(enrichment),
            "attack": attack or [],
            "ml": ml or {"available": False},
            "enrichment": enrichment,
        }

    def summarize(self, records: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Build the run-level summary object from per-IOC records."""
        counts = {"Malicious": 0, "Suspicious": 0, "Low": 0, "Clean": 0}
        for rec in records:
            counts[rec.get("verdict", "Clean")] = \
                counts.get(rec.get("verdict", "Clean"), 0) + 1

        top_threats = sorted(records, key=lambda r: r.get("score", 0),
                             reverse=True)
        top_threats = [r for r in top_threats if r.get("score", 0) >= 50][:10]

        return {
            "run_date": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "total_iocs": len(records),
            "malicious": counts["Malicious"],
            "suspicious": counts["Suspicious"],
            "low": counts["Low"],
            "clean": counts["Clean"],
            "top_threats": [self._slim(r) for r in top_threats],
            "iocs": records,
        }

    @staticmethod
    def _sources_hit(enrichment: Dict[str, Any]) -> List[str]:
        """Names of sources that returned a positive/usable result."""
        hit: List[str] = []
        for name, data in (enrichment or {}).items():
            if not isinstance(data, dict) or not data.get("available"):
                continue
            positive = (
                data.get("malicious", 0)
                or data.get("abuse_confidence", 0)
                or data.get("pulse_count", 0)
                or data.get("threatfox_hit")
                or data.get("urlhaus_hit")
                or data.get("malwarebazaar_hit")
                or data.get("newly_registered")
                or data.get("found")
            )
            if positive:
                hit.append(name)
        return hit

    @staticmethod
    def _slim(record: Dict[str, Any]) -> Dict[str, Any]:
        """A lightweight projection of a record for the top-threats list."""
        return {
            "ioc": record["ioc"],
            "type": record["type"],
            "score": record["score"],
            "verdict": record["verdict"],
            "top_reason": record["reasons"][0] if record.get("reasons") else "",
        }
