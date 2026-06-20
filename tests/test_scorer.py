"""Tests for the explainable rule-based scorer."""

from modules.scorer import RiskScorer


def test_clean_when_no_signals():
    s = RiskScorer()
    out = s.score({})
    assert out["score"] == 0
    assert out["verdict"] == "Clean"
    assert out["reasons"]  # always populated


def test_malicious_stacks_and_caps_at_100():
    s = RiskScorer()
    enrichment = {
        "virustotal": {"available": True, "malicious": 40, "reputation": -50},
        "abuseipdb": {"available": True, "abuse_confidence": 95, "total_reports": 100},
        "threatfox": {"available": True, "threatfox_hit": True,
                      "malware": "Emotet", "threat_type": "botnet_cc"},
        "otx": {"available": True, "pulse_count": 12,
                "malware_families": ["Emotet"]},
    }
    out = s.score(enrichment)
    assert out["score"] == 100          # capped
    assert out["verdict"] == "Malicious"
    assert len(out["reasons"]) >= 4


def test_every_point_has_a_reason():
    s = RiskScorer()
    enrichment = {"otx": {"available": True, "pulse_count": 3}}
    out = s.score(enrichment)
    assert out["score"] == s.w_otx
    assert any("OTX" in r for r in out["reasons"])


def test_verdict_bands():
    s = RiskScorer()
    assert s.verdict(10) == "Clean"
    assert s.verdict(30) == "Low"
    assert s.verdict(60) == "Suspicious"
    assert s.verdict(90) == "Malicious"


def test_newly_registered_domain_adds_points():
    s = RiskScorer()
    out = s.score({"passive": {"available": True, "newly_registered": True,
                               "domain_age_days": 5}})
    assert out["score"] == s.w_new_domain
    assert any("Newly registered" in r for r in out["reasons"])


def test_urlhaus_hit_scores():
    s = RiskScorer()
    out = s.score({"urlhaus": {"available": True, "urlhaus_hit": True,
                               "threat": "malware_download", "signature": "Emotet"}})
    assert out["score"] == s.w_urlhaus
    assert any("URLhaus" in r for r in out["reasons"])


def test_malwarebazaar_hit_scores():
    s = RiskScorer()
    out = s.score({"malwarebazaar": {"available": True, "malwarebazaar_hit": True,
                                     "signature": "AgentTesla"}})
    assert out["score"] == s.w_malwarebazaar
    assert any("MalwareBazaar" in r for r in out["reasons"])
