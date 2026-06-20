"""Tests for the aggregator (record build + run summary)."""

from modules.aggregator import Aggregator


def _record(agg, ioc, score_val, verdict):
    return agg.build_record(
        ioc=ioc, ioc_type="domain",
        enrichment={"virustotal": {"available": True, "malicious": 10, "found": True}},
        score={"score": score_val, "verdict": verdict, "reasons": ["because"]},
        attack=[{"technique_id": "T1071", "technique_name": "C2", "why": "x"}],
        ml={"available": True, "ml_risk_probability": 0.9, "ml_verdict": "Malicious"},
    )


def test_build_record_shape():
    agg = Aggregator()
    rec = _record(agg, "evil.com", 80, "Malicious")
    assert rec["ioc"] == "evil.com"
    assert rec["verdict"] == "Malicious"
    assert "virustotal" in rec["sources_hit"]
    assert rec["attack"][0]["technique_id"] == "T1071"
    assert rec["ml"]["available"] is True


def test_summary_counts_and_top_threats():
    agg = Aggregator()
    records = [
        _record(agg, "evil.com", 80, "Malicious"),
        _record(agg, "sus.com", 60, "Suspicious"),
        _record(agg, "ok.com", 5, "Clean"),
    ]
    summary = agg.summarize(records)
    assert summary["total_iocs"] == 3
    assert summary["malicious"] == 1
    assert summary["suspicious"] == 1
    assert summary["clean"] == 1
    # only score >= 50 appear in top_threats, highest first
    assert [t["ioc"] for t in summary["top_threats"]] == ["evil.com", "sus.com"]
