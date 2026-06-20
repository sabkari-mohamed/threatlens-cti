"""Tests for MITRE ATT&CK mapping."""

from modules.attack_mapper import AttackMapper


def test_threatfox_c2_maps_to_t1071():
    m = AttackMapper()
    techniques = m.map({"threatfox": {"threatfox_hit": True,
                                      "threat_type": "botnet_cc",
                                      "threat_types": ["botnet_cc"]}})
    ids = [t["technique_id"] for t in techniques]
    assert "T1071" in ids
    assert all(t["why"] for t in techniques)


def test_phishing_keyword_maps_to_t1566():
    m = AttackMapper()
    techniques = m.map({"virustotal": {"categories": ["phishing"]}})
    ids = [t["technique_id"] for t in techniques]
    assert "T1566" in ids


def test_newly_registered_domain_maps_phishing():
    m = AttackMapper()
    techniques = m.map({"passive": {"newly_registered": True}})
    ids = [t["technique_id"] for t in techniques]
    assert "T1566" in ids


def test_urlhaus_hit_maps_ingress_tool_transfer():
    m = AttackMapper()
    techniques = m.map({"urlhaus": {"urlhaus_hit": True, "tags": []}})
    ids = [t["technique_id"] for t in techniques]
    assert "T1105" in ids


def test_malwarebazaar_signature_keyword_maps():
    m = AttackMapper()
    techniques = m.map({"malwarebazaar": {"signature": "ransomware-x", "tags": []}})
    ids = [t["technique_id"] for t in techniques]
    assert "T1486" in ids  # ransomware -> Data Encrypted for Impact


def test_no_signals_returns_empty():
    m = AttackMapper()
    assert m.map({}) == []


def test_dedup_techniques():
    m = AttackMapper()
    techniques = m.map({
        "virustotal": {"categories": ["phishing", "phish"]},
        "passive": {"newly_registered": True},
    })
    ids = [t["technique_id"] for t in techniques]
    assert ids.count("T1566") == 1
